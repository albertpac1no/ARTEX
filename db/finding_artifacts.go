package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// FindingArtifact is a blob-bound artifact (screenshot, DOM snapshot, console
// log, trace, replay script) attached to a finding as supporting evidence.
type FindingArtifact struct {
	ID        int64     `json:"id"`
	FindingID int64     `json:"finding_id"`
	TaskID    int64     `json:"task_id"`
	Kind      string    `json:"kind"`
	Mime      string    `json:"mime"`
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

const findingArtifactCols = `id, finding_id, task_id, kind, mime, filename, size_bytes, sha256, note, created_at`

func scanFindingArtifact(sc interface{ Scan(...any) error }) (FindingArtifact, error) {
	var a FindingArtifact
	err := sc.Scan(&a.ID, &a.FindingID, &a.TaskID, &a.Kind, &a.Mime, &a.Filename, &a.SizeBytes, &a.SHA256, &a.Note, &a.CreatedAt)
	return a, err
}

// AddFindingArtifact inserts an artifact row. The same content attached to the
// same finding (same sha256) is deduplicated: the existing row is returned with
// created=false (an empty filename/note is filled from the new request).
func (d *DB) AddFindingArtifact(ctx context.Context, a FindingArtifact) (FindingArtifact, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out FindingArtifact
	var inserted bool
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_artifacts(finding_id, task_id, kind, mime, filename, size_bytes, sha256, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (finding_id, sha256) DO UPDATE SET
    filename = CASE WHEN finding_artifacts.filename = '' THEN EXCLUDED.filename ELSE finding_artifacts.filename END,
    note     = CASE WHEN finding_artifacts.note = '' THEN EXCLUDED.note ELSE finding_artifacts.note END
RETURNING `+findingArtifactCols+`, (xmax = 0)`,
		a.FindingID, a.TaskID, a.Kind, a.Mime, a.Filename, a.SizeBytes, a.SHA256, a.Note).
		Scan(&out.ID, &out.FindingID, &out.TaskID, &out.Kind, &out.Mime, &out.Filename, &out.SizeBytes, &out.SHA256, &out.Note, &out.CreatedAt, &inserted)
	if err != nil {
		return FindingArtifact{}, false, err
	}
	return out, inserted, nil
}

// GetFindingArtifact returns one artifact of a finding, or nil when absent.
func (d *DB) GetFindingArtifact(findingID, id int64) (*FindingArtifact, error) {
	a, err := scanFindingArtifact(d.QueryRow(`
SELECT `+findingArtifactCols+` FROM finding_artifacts WHERE finding_id=$1 AND id=$2`, findingID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// FindingArtifactBySHA returns the artifact with this content hash attached to
// the finding, or nil when absent.
func (d *DB) FindingArtifactBySHA(ctx context.Context, findingID int64, sha string) (*FindingArtifact, error) {
	a, err := scanFindingArtifact(d.QueryRowContext(ctx, `
SELECT `+findingArtifactCols+` FROM finding_artifacts WHERE finding_id=$1 AND sha256=$2`, findingID, sha))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListFindingArtifacts returns the artifacts attached to one finding.
func (d *DB) ListFindingArtifacts(findingID int64) ([]FindingArtifact, error) {
	rows, err := d.Query(`
SELECT `+findingArtifactCols+` FROM finding_artifacts WHERE finding_id=$1 ORDER BY created_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingArtifact{}
	for rows.Next() {
		a, err := scanFindingArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FindingArtifactBytesByTask returns the total artifact bytes stored for a task.
func (d *DB) FindingArtifactBytesByTask(taskID int64) (int64, error) {
	var total int64
	err := d.QueryRow(`SELECT COALESCE(SUM(size_bytes),0) FROM finding_artifacts WHERE task_id=$1`, taskID).Scan(&total)
	return total, err
}

// FindingArtifactsByNodeID returns the task's artifacts grouped by the
// exploration finding node id (the key the report uses for its findings).
func (d *DB) FindingArtifactsByNodeID(taskID int64) (map[int64][]FindingArtifact, error) {
	out := map[int64][]FindingArtifact{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT f.node_id, a.id, a.finding_id, a.task_id, a.kind, a.mime, a.filename, a.size_bytes, a.sha256, a.note, a.created_at
FROM finding_artifacts a
JOIN findings f ON f.id = a.finding_id
WHERE f.task_id=$1 AND f.node_id IS NOT NULL
ORDER BY a.created_at, a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var a FindingArtifact
		if err := rows.Scan(&nid, &a.ID, &a.FindingID, &a.TaskID, &a.Kind, &a.Mime, &a.Filename, &a.SizeBytes, &a.SHA256, &a.Note, &a.CreatedAt); err != nil {
			return nil, err
		}
		out[nid] = append(out[nid], a)
	}
	return out, rows.Err()
}

// FindingArtifactsByFindingIDs returns the artifacts of the given finding rows
// grouped by finding record id (used by JSON exports).
func (d *DB) FindingArtifactsByFindingIDs(ids []int64) (map[int64][]FindingArtifact, error) {
	out := map[int64][]FindingArtifact{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT `+findingArtifactCols+` FROM finding_artifacts WHERE finding_id = ANY($1::bigint[]) ORDER BY created_at, id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanFindingArtifact(rows)
		if err != nil {
			return nil, err
		}
		out[a.FindingID] = append(out[a.FindingID], a)
	}
	return out, rows.Err()
}
