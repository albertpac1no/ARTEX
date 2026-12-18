package db

import "database/sql"

// VerifiedFindingRow is one standalone findings row in the verified
// verification state (plus its exploration node link and triage state), used by
// the report endgame reconciliation (ported from Cerberos report/endgame.ts).
type VerifiedFindingRow struct {
	FindingID        int64
	NodeID           *int64
	Name             string
	Severity         string
	VulnClass        string
	Status           string
	PoeLevel         int
	VerificationNote string
}

// VerifiedFindingsByTask returns every standalone findings row of a task whose
// verification_status is 'verified', ordered by id. Rows whose exploration node
// is missing or was trimmed still come back (NodeID nil or not in the report
// list) so the reconciliation section can surface them instead of dropping them.
func (d *DB) VerifiedFindingsByTask(taskID int64) ([]VerifiedFindingRow, error) {
	out := []VerifiedFindingRow{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT id, node_id, COALESCE(name,''), COALESCE(severity,''), COALESCE(vulnclass,''),
			COALESCE(status,'pending'), COALESCE(poe_level,0), COALESCE(verification_note,'')
		FROM findings
		WHERE task_id=$1 AND verification_status=$2
		ORDER BY id`, taskID, VerificationVerified)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r VerifiedFindingRow
		var nodeID sql.NullInt64
		if err := rows.Scan(&r.FindingID, &nodeID, &r.Name, &r.Severity, &r.VulnClass, &r.Status, &r.PoeLevel, &r.VerificationNote); err != nil {
			return nil, err
		}
		if nodeID.Valid {
			v := nodeID.Int64
			r.NodeID = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
