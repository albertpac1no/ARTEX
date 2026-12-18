package db

import (
	"context"
	"time"
)

// FindingOOBEvidence is one out-of-band callback (DNSLog/Interactsh) bound to a
// finding as supporting evidence. It never changes the finding's verification
// status by itself.
type FindingOOBEvidence struct {
	ID           int64      `json:"id"`
	FindingID    int64      `json:"finding_id"`
	TaskID       int64      `json:"task_id"`
	FactID       *int64     `json:"fact_id,omitempty"`
	AllocationID string     `json:"allocation_id"`
	Host         string     `json:"host"`
	Protocol     string     `json:"protocol"`
	ObservedAt   *time.Time `json:"observed_at,omitempty"`
	Note         string     `json:"note"`
	CreatedAt    time.Time  `json:"created_at"`
}

// AddFindingOOBEvidence inserts one OOB evidence binding. A duplicate
// (finding_id, allocation_id, host) returns the existing row with created=false.
func (d *DB) AddFindingOOBEvidence(ctx context.Context, ev FindingOOBEvidence) (FindingOOBEvidence, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out FindingOOBEvidence
	var inserted bool
	// A duplicate binding fills in metadata the first binding lacked (fact id,
	// observed time, protocol, note) without overwriting what was already bound.
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_oob_evidence(finding_id, task_id, fact_id, allocation_id, host, protocol, observed_at, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (finding_id, allocation_id, host) DO UPDATE SET
    fact_id     = COALESCE(finding_oob_evidence.fact_id, EXCLUDED.fact_id),
    observed_at = COALESCE(finding_oob_evidence.observed_at, EXCLUDED.observed_at),
    protocol    = CASE WHEN finding_oob_evidence.protocol = '' THEN EXCLUDED.protocol ELSE finding_oob_evidence.protocol END,
    note        = CASE WHEN finding_oob_evidence.note = '' THEN EXCLUDED.note ELSE finding_oob_evidence.note END
RETURNING id, finding_id, task_id, fact_id, allocation_id, host, protocol, observed_at, note, created_at, (xmax = 0)`,
		ev.FindingID, ev.TaskID, ev.FactID, ev.AllocationID, ev.Host, ev.Protocol, ev.ObservedAt, ev.Note).
		Scan(&out.ID, &out.FindingID, &out.TaskID, &out.FactID, &out.AllocationID, &out.Host, &out.Protocol, &out.ObservedAt, &out.Note, &out.CreatedAt, &inserted)
	if err != nil {
		return FindingOOBEvidence{}, false, err
	}
	return out, inserted, nil
}

// ListFindingOOBEvidence returns the OOB evidence bound to one finding.
func (d *DB) ListFindingOOBEvidence(findingID int64) ([]FindingOOBEvidence, error) {
	rows, err := d.Query(`
SELECT id, finding_id, task_id, fact_id, allocation_id, host, protocol, observed_at, note, created_at
FROM finding_oob_evidence WHERE finding_id=$1 ORDER BY created_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingOOBEvidence{}
	for rows.Next() {
		var ev FindingOOBEvidence
		if err := rows.Scan(&ev.ID, &ev.FindingID, &ev.TaskID, &ev.FactID, &ev.AllocationID, &ev.Host, &ev.Protocol, &ev.ObservedAt, &ev.Note, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// FindingOOBEvidenceByNodeID returns the task's OOB evidence grouped by the
// exploration finding node id (the key the report uses for its findings).
func (d *DB) FindingOOBEvidenceByNodeID(taskID int64) (map[int64][]FindingOOBEvidence, error) {
	out := map[int64][]FindingOOBEvidence{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT f.node_id, e.id, e.finding_id, e.task_id, e.fact_id, e.allocation_id, e.host, e.protocol, e.observed_at, e.note, e.created_at
FROM finding_oob_evidence e
JOIN findings f ON f.id = e.finding_id
WHERE f.task_id=$1 AND f.node_id IS NOT NULL
ORDER BY e.created_at, e.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var ev FindingOOBEvidence
		if err := rows.Scan(&nid, &ev.ID, &ev.FindingID, &ev.TaskID, &ev.FactID, &ev.AllocationID, &ev.Host, &ev.Protocol, &ev.ObservedAt, &ev.Note, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out[nid] = append(out[nid], ev)
	}
	return out, rows.Err()
}
