package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Assessment outcomes.
const (
	AssessmentConfirmed    = "confirmed"
	AssessmentRefuted      = "refuted"
	AssessmentInconclusive = "inconclusive"
	AssessmentBlocked      = "blocked"
)

// FindingAssessment is one verifier verdict for a finding at an evidence
// version. A later assessment of the same evidence version supersedes the
// earlier one (assessment_version increases).
type FindingAssessment struct {
	ID                  int64           `json:"id"`
	TaskID              int64           `json:"task_id"`
	FindingID           int64           `json:"finding_id"`
	EvidenceVersion     int64           `json:"evidence_version"`
	AssessmentVersion   int             `json:"assessment_version"`
	Outcome             string          `json:"outcome"`
	SevenQuestions      json.RawMessage `json:"seven_questions"`
	Counterevidence     string          `json:"counterevidence"`
	Confidence          int             `json:"confidence"`
	ConfidenceRationale string          `json:"confidence_rationale"`
	CVSSVector          string          `json:"cvss_vector"`
	CVSSScore           float64         `json:"cvss_score"`
	SeverityRecommended string          `json:"severity_recommended"`
	PositiveTrafficIDs  json.RawMessage `json:"positive_traffic_ids"`
	NegativeTrafficIDs  json.RawMessage `json:"negative_traffic_ids"`
	SuccessPattern      string          `json:"success_pattern"`
	NegativePattern     string          `json:"negative_pattern"`
	ResidualUncertainty string          `json:"residual_uncertainty"`
	VerifierAgent       string          `json:"verifier_agent"`
	CreatedAt           time.Time       `json:"created_at"`
}

func ValidAssessmentOutcome(o string) bool {
	switch o {
	case AssessmentConfirmed, AssessmentRefuted, AssessmentInconclusive, AssessmentBlocked:
		return true
	}
	return false
}

// InsertFindingAssessment stores an assessment as the next version for
// (finding, evidence_version).
func (d *DB) InsertFindingAssessment(a *FindingAssessment) (*FindingAssessment, error) {
	if !ValidAssessmentOutcome(a.Outcome) {
		return nil, errors.New("invalid assessment outcome")
	}
	if a.Confidence < 0 || a.Confidence > 100 {
		return nil, errors.New("confidence must be 0-100")
	}
	if a.VerifierAgent == "" {
		a.VerifierAgent = "verifier"
	}
	if len(a.SevenQuestions) == 0 {
		a.SevenQuestions = json.RawMessage(`{}`)
	}
	if len(a.PositiveTrafficIDs) == 0 {
		a.PositiveTrafficIDs = json.RawMessage(`[]`)
	}
	if len(a.NegativeTrafficIDs) == 0 {
		a.NegativeTrafficIDs = json.RawMessage(`[]`)
	}
	row := d.QueryRow(`INSERT INTO finding_assessments
		(task_id, finding_id, evidence_version, assessment_version, outcome, seven_questions, counterevidence,
		 confidence, confidence_rationale, cvss_vector, cvss_score, severity_recommended,
		 positive_traffic_ids, negative_traffic_ids, success_pattern, negative_pattern, residual_uncertainty, verifier_agent)
		VALUES (NULLIF($1,0), $2, $3,
		 (SELECT COALESCE(MAX(assessment_version),0)+1 FROM finding_assessments WHERE finding_id=$2 AND evidence_version=$3),
		 $4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		RETURNING id, assessment_version, created_at`,
		a.TaskID, a.FindingID, a.EvidenceVersion, a.Outcome, string(jsonbClean(a.SevenQuestions)), a.Counterevidence,
		a.Confidence, a.ConfidenceRationale, a.CVSSVector, a.CVSSScore, a.SeverityRecommended,
		string(jsonbClean(a.PositiveTrafficIDs)), string(jsonbClean(a.NegativeTrafficIDs)),
		a.SuccessPattern, a.NegativePattern, a.ResidualUncertainty, a.VerifierAgent)
	if err := row.Scan(&a.ID, &a.AssessmentVersion, &a.CreatedAt); err != nil {
		return nil, err
	}
	return a, nil
}

const assessmentCols = `id, COALESCE(task_id,0), finding_id, evidence_version, assessment_version, outcome, seven_questions, counterevidence,
 confidence, confidence_rationale, cvss_vector, cvss_score, severity_recommended, positive_traffic_ids, negative_traffic_ids,
 success_pattern, negative_pattern, residual_uncertainty, verifier_agent, created_at`

func scanAssessment(sc interface{ Scan(...any) error }) (*FindingAssessment, error) {
	var a FindingAssessment
	err := sc.Scan(&a.ID, &a.TaskID, &a.FindingID, &a.EvidenceVersion, &a.AssessmentVersion, &a.Outcome, &a.SevenQuestions, &a.Counterevidence,
		&a.Confidence, &a.ConfidenceRationale, &a.CVSSVector, &a.CVSSScore, &a.SeverityRecommended, &a.PositiveTrafficIDs, &a.NegativeTrafficIDs,
		&a.SuccessPattern, &a.NegativePattern, &a.ResidualUncertainty, &a.VerifierAgent, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListFindingAssessments returns a finding's assessments, newest first.
func (d *DB) ListFindingAssessments(findingID int64) ([]*FindingAssessment, error) {
	rows, err := d.Query(`SELECT `+assessmentCols+` FROM finding_assessments WHERE finding_id=$1 ORDER BY id DESC LIMIT 100`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingAssessment{}
	for rows.Next() {
		a, err := scanAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LatestFindingAssessment returns the newest assessment of a finding at an
// evidence version (any version when evidenceVersion < 0), or nil.
func (d *DB) LatestFindingAssessment(findingID, evidenceVersion int64) (*FindingAssessment, error) {
	q := `SELECT ` + assessmentCols + ` FROM finding_assessments WHERE finding_id=$1`
	args := []any{findingID}
	if evidenceVersion >= 0 {
		q += ` AND evidence_version=$2`
		args = append(args, evidenceVersion)
	}
	q += ` ORDER BY id DESC LIMIT 1`
	a, err := scanAssessment(d.QueryRow(q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// Verification job / report request queues. Both are deduplicated by
// (finding_id, evidence_version): a second request for the same evidence is a
// no-op while the first is pending/running, and resets a finished row.

// EnqueueVerificationJob requests a verifier run for a finding at an evidence
// version. It returns true when a new job was created (not already queued).
func (d *DB) EnqueueVerificationJob(taskID, findingID, evidenceVersion int64, reason string) (bool, error) {
	res, err := d.Exec(`INSERT INTO finding_verification_jobs(task_id, finding_id, evidence_version, status, reason)
		VALUES (NULLIF($1,0),$2,$3,'pending',$4)
		ON CONFLICT (finding_id, evidence_version) DO UPDATE SET
		  status='pending', reason=EXCLUDED.reason, error='', updated_at=now(), completed_at=NULL
		WHERE finding_verification_jobs.status IN ('done','failed','cancelled')
		RETURNING id`, taskID, findingID, evidenceVersion, reason)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil // 0 = already pending/running
}

// VerificationJobStatus reports the job state for a finding/evidence version.
func (d *DB) VerificationJobStatus(findingID, evidenceVersion int64) (string, error) {
	var status string
	err := d.QueryRow(`SELECT status FROM finding_verification_jobs WHERE finding_id=$1 AND evidence_version=$2`, findingID, evidenceVersion).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return status, err
}

func (d *DB) FinishVerificationJob(findingID, evidenceVersion int64, status, errText string) {
	_, _ = d.Exec(`UPDATE finding_verification_jobs SET status=$3, error=$4, attempt=attempt+1, updated_at=now(), completed_at=now()
		WHERE finding_id=$1 AND evidence_version=$2`, findingID, evidenceVersion, status, cutText(errText, 500))
}

// EnqueueReportRequest deduplicated reporter trigger for a confirmed finding.
func (d *DB) EnqueueReportRequest(taskID, findingID, evidenceVersion, assessmentID int64) (bool, error) {
	res, err := d.Exec(`INSERT INTO finding_report_requests(task_id, finding_id, evidence_version, assessment_id, status)
		VALUES (NULLIF($1,0),$2,$3,NULLIF($4,0),'pending')
		ON CONFLICT (finding_id, evidence_version) DO UPDATE SET status='pending', updated_at=now()
		WHERE finding_report_requests.status IN ('done','failed')
		RETURNING id`, taskID, findingID, evidenceVersion, assessmentID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (d *DB) SetReportRequestStatus(findingID, evidenceVersion int64, status string) {
	_, _ = d.Exec(`UPDATE finding_report_requests SET status=$3, updated_at=now() WHERE finding_id=$1 AND evidence_version=$2`,
		findingID, evidenceVersion, status)
}

func cutText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// LatestAssessmentsByFindings returns the newest assessment per finding id for
// the given standalone finding ids (one query; used by the SARIF export).
func (d *DB) LatestAssessmentsByFindings(ids []int64) (map[int64]*FindingAssessment, error) {
	out := map[int64]*FindingAssessment{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT DISTINCT ON (finding_id) `+assessmentCols+`
		FROM finding_assessments WHERE finding_id = ANY($1) ORDER BY finding_id, id DESC`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAssessment(rows)
		if err != nil {
			return nil, err
		}
		out[a.FindingID] = a
	}
	return out, rows.Err()
}
