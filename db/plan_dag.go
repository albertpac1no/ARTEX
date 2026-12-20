package db

import (
	"errors"
	"fmt"
)

// Phase 5: plan-DAG hardening. Intents can declare hard dependencies —
// required facts (must be confirmed) and upstream intents — recorded as
// `requires` edges. The plan revision is an optimistic-concurrency token for
// planners that batch several intent writes, and revoking a fact blocks every
// intent that transitively depends on it.

const (
	// RelRequires: src (intent) requires dst (fact or intent).
	RelRequires = "requires"

	// BlockedCodeDependencyUnconfirmed: a required fact is not confirmed.
	BlockedCodeDependencyUnconfirmed = "dependency_unconfirmed"
	// BlockedCodeDependencyRevoked: a required fact was revoked.
	BlockedCodeDependencyRevoked = "dependency_revoked"

	maxPlanDepth = 16
)

// ErrPlanRevisionConflict is returned when expected_plan_revision no longer
// matches: another writer changed the plan since the planner read it.
var ErrPlanRevisionConflict = errors.New("plan_revision_conflict: the plan changed since it was read; list the intents again and retry")

// ErrPlanCycle is returned when a new dependency would close a cycle.
var ErrPlanCycle = errors.New("plan_cycle: depends_on_intent_ids would create a dependency cycle")

// ErrPlanTooDeep is returned when the dependency chain exceeds maxPlanDepth.
var ErrPlanTooDeep = fmt.Errorf("plan_too_deep: the dependency chain exceeds %d levels", maxPlanDepth)

// PlanDeps carries the dependency declaration of one new intent.
type PlanDeps struct {
	RequiredFactIDs      []int64
	DependsOnIntentIDs   []int64
	ExpectedPlanRevision *int64 // nil = no optimistic check
}

// PlanRevision returns the exploration's current plan revision.
func (s *ExplorationStore) PlanRevision() (int64, error) {
	var rev int64
	err := s.db.QueryRow(`SELECT plan_revision FROM explorations WHERE id=$1`, s.expID).Scan(&rev)
	return rev, err
}

// BumpPlanRevision increments the plan revision.
func (s *ExplorationStore) BumpPlanRevision() error {
	_, err := s.db.Exec(`UPDATE explorations SET plan_revision=plan_revision+1 WHERE id=$1`, s.expID)
	return err
}

// requiresEdges returns the exploration's requires edges as src → dsts.
func (s *ExplorationStore) requiresEdges() (map[int64][]int64, error) {
	rows, err := s.db.Query(`SELECT src_id, dst_id FROM exploration_edges WHERE exploration_id=$1 AND rel=$2`, s.expID, RelRequires)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var a, b int64
		if err := rows.Scan(&a, &b); err != nil {
			return nil, err
		}
		out[a] = append(out[a], b)
	}
	return out, rows.Err()
}

// AddIntentWithDeps creates an intent with declared dependencies. The intent is
// created open when every required fact is confirmed, otherwise blocked with
// blocked_code=dependency_unconfirmed (it is reopened when the fact is
// confirmed). Cycles, unknown ids and over-deep chains are refused before any
// write. The plan revision is bumped.
func (s *ExplorationStore) AddIntentWithDeps(payload map[string]any, priority int, anchors []int64, origin string, deps PlanDeps) (id int64, blockedCode string, err error) {
	if origin == "" {
		origin = "planner"
	}
	if deps.ExpectedPlanRevision != nil {
		rev, err := s.PlanRevision()
		if err != nil {
			return 0, "", err
		}
		if rev != *deps.ExpectedPlanRevision {
			return 0, "", fmt.Errorf("%w (expected %d, current %d)", ErrPlanRevisionConflict, *deps.ExpectedPlanRevision, rev)
		}
	}
	unconfirmed := 0
	for _, fid := range deps.RequiredFactIDs {
		n, err := s.GetNode(fid)
		if err != nil {
			return 0, "", err
		}
		if n == nil || n.Kind != KindFact {
			return 0, "", fmt.Errorf("required_fact_ids: %d is not a fact node of this task", fid)
		}
		if n.State != "confirmed" {
			unconfirmed++
		}
	}
	edges, err := s.requiresEdges()
	if err != nil {
		return 0, "", err
	}
	// Cycle/depth check on the hypothetical graph. The new node's id is unknown
	// until insert; use a sentinel that cannot collide with a real id.
	const sentinel int64 = -1
	proposed := map[int64][]int64{}
	for k, v := range edges {
		proposed[k] = append([]int64(nil), v...)
	}
	seenDep := map[int64]bool{}
	for _, iid := range deps.DependsOnIntentIDs {
		if iid == 0 || seenDep[iid] {
			continue
		}
		seenDep[iid] = true
		n, err := s.GetNode(iid)
		if err != nil {
			return 0, "", err
		}
		if n == nil || n.Kind != KindIntent {
			return 0, "", fmt.Errorf("depends_on_intent_ids: %d is not an intent node of this task", iid)
		}
		proposed[sentinel] = append(proposed[sentinel], iid)
	}
	// A new node has no dependants yet, so its own edges cannot close a cycle;
	// only the depth bound applies here. Cycles are refused by Require.
	if depth(proposed, sentinel, map[int64]int{}) > maxPlanDepth {
		return 0, "", ErrPlanTooDeep
	}
	state, reason := "open", ""
	if unconfirmed > 0 {
		state, reason, blockedCode = "blocked", fmt.Sprintf("%d required fact(s) not confirmed", unconfirmed), BlockedCodeDependencyUnconfirmed
	}
	id, err = s.AddNode(KindIntent, payload, priority, state, origin, anchors)
	if err != nil {
		return 0, "", err
	}
	for _, fid := range deps.RequiredFactIDs {
		if err := s.Link(id, RelRequires, fid); err != nil {
			return id, blockedCode, err
		}
	}
	for iid := range seenDep {
		if err := s.Link(id, RelRequires, iid); err != nil {
			return id, blockedCode, err
		}
	}
	if blockedCode != "" {
		if _, err := s.db.Exec(`UPDATE exploration_nodes SET blocked_reason=$3, blocked_code=$4 WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason, blockedCode); err != nil {
			return id, blockedCode, err
		}
	}
	return id, blockedCode, s.BumpPlanRevision()
}

// reaches reports whether start can reach target following requires edges.
func reaches(edges map[int64][]int64, start, target int64, seen map[int64]bool) bool {
	if start == target {
		return true
	}
	if seen[start] {
		return false
	}
	seen[start] = true
	for _, next := range edges[start] {
		if reaches(edges, next, target, seen) {
			return true
		}
	}
	return false
}

// Require adds a `requires` edge from an existing intent to a fact or intent,
// refusing a cycle or an over-deep chain, and blocks the intent when a newly
// required fact is not confirmed. The plan revision is bumped.
func (s *ExplorationStore) Require(intentID, depID int64) error {
	intent, err := s.GetNode(intentID)
	if err != nil || intent == nil || intent.Kind != KindIntent {
		return errors.New("not an intent")
	}
	dep, err := s.GetNode(depID)
	if err != nil || dep == nil || (dep.Kind != KindIntent && dep.Kind != KindFact) {
		return errors.New("dependency must be a fact or intent node of this task")
	}
	edges, err := s.requiresEdges()
	if err != nil {
		return err
	}
	if depID == intentID || (dep.Kind == KindIntent && reaches(edges, depID, intentID, map[int64]bool{})) {
		return ErrPlanCycle
	}
	edges[intentID] = append(edges[intentID], depID)
	if depth(edges, intentID, map[int64]int{}) > maxPlanDepth || depth(edges, depID, map[int64]int{}) > maxPlanDepth {
		return ErrPlanTooDeep
	}
	if err := s.Link(intentID, RelRequires, depID); err != nil {
		return err
	}
	if dep.Kind == KindFact && dep.State != "confirmed" && intent.BlockedCode == "" {
		if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason=$3, blocked_code=$4, unclaim_token=NULL, content_version=content_version+1
			WHERE id=$1 AND exploration_id=$2`, intentID, s.expID, "required fact is not confirmed", BlockedCodeDependencyUnconfirmed); err != nil {
			return err
		}
	}
	return s.BumpPlanRevision()
}

// depth returns the longest chain length (edges) starting at node.
func depth(edges map[int64][]int64, node int64, memo map[int64]int) int {
	if d, ok := memo[node]; ok {
		return d
	}
	memo[node] = 0 // cycle guard
	best := 0
	for _, next := range edges[node] {
		if d := 1 + depth(edges, next, memo); d > best {
			best = d
		}
	}
	memo[node] = best
	return best
}

// RevokeFact dismisses a fact and blocks every intent that transitively
// requires it (blocked_code=dependency_revoked). Intents blocked by an operator
// (any other blocked_code) are left untouched. Returns the blocked intent ids,
// running ones first.
func (s *ExplorationStore) RevokeFact(factID int64, reason string) ([]int64, error) {
	n, err := s.GetNode(factID)
	if err != nil || n == nil {
		return nil, errors.New("fact not found")
	}
	if n.Kind != KindFact {
		return nil, errors.New("node is not a fact")
	}
	edges, err := s.requiresEdges()
	if err != nil {
		return nil, err
	}
	// reverse: dst → srcs
	reverse := map[int64][]int64{}
	for src, dsts := range edges {
		for _, dst := range dsts {
			reverse[dst] = append(reverse[dst], src)
		}
	}
	blocked := []int64{}
	wasRunning := map[int64]bool{}
	seen := map[int64]bool{}
	var walk func(int64)
	walk = func(node int64) {
		for _, src := range reverse[node] {
			if seen[src] {
				continue
			}
			seen[src] = true
			intent, err := s.GetNode(src)
			if err != nil || intent == nil || intent.Kind != KindIntent {
				continue
			}
			switch intent.State {
			case "done", "deleted", "stopped", "exhausted":
				continue
			}
			if intent.BlockedReason != "" && intent.BlockedCode == "" {
				continue // operator-blocked: never touched
			}
			if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='blocked', blocked_reason=$3, blocked_code=$4, unclaim_token=NULL, content_version=content_version+1
				WHERE id=$1 AND exploration_id=$2`, src, s.expID, reason, BlockedCodeDependencyRevoked); err == nil {
				wasRunning[src] = intent.State == "running"
				blocked = append(blocked, src)
			}
			walk(src)
		}
	}
	walk(factID)
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='dismissed', content_version=content_version+1 WHERE id=$1 AND exploration_id=$2`, factID, s.expID); err != nil {
		return blocked, err
	}
	_ = s.BumpPlanRevision()
	// running intents first so the caller stops live work before the rest
	out := make([]int64, 0, len(blocked))
	for _, id := range blocked {
		if wasRunning[id] {
			out = append(out, id)
		}
	}
	for _, id := range blocked {
		if !wasRunning[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// ReopenSatisfiedDependencyBlocks reopens intents blocked only by a dependency
// code whose dependencies are now all satisfied. Operator blocks and other
// block reasons are never reopened.
func (s *ExplorationStore) ReopenSatisfiedDependencyBlocks() (int, error) {
	rows, err := s.db.Query(`SELECT id FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='intent' AND state='blocked' AND blocked_code IN ($2,$3)`, s.expID, BlockedCodeDependencyUnconfirmed, BlockedCodeDependencyRevoked)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}
	edges, err := s.requiresEdges()
	if err != nil {
		return 0, err
	}
	reopened := 0
	for _, id := range ids {
		ok := true
		for _, dep := range edges[id] {
			n, err := s.GetNode(dep)
			if err != nil || n == nil {
				ok = false
				break
			}
			if n.Kind == KindFact && n.State != "confirmed" {
				ok = false
				break
			}
			if n.Kind == KindIntent && (n.State == "blocked" || n.State == "deleted") {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		res, err := s.db.Exec(`UPDATE exploration_nodes SET state='open', blocked_reason=NULL, blocked_code='', content_version=content_version+1
			WHERE id=$1 AND exploration_id=$2 AND state='blocked' AND blocked_code IN ($3,$4)`, id, s.expID, BlockedCodeDependencyUnconfirmed, BlockedCodeDependencyRevoked)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 1 {
				reopened++
			}
		}
	}
	if reopened > 0 {
		_ = s.BumpPlanRevision()
	}
	return reopened, nil
}

// ConfirmFact marks a fact confirmed (re-confirmation) and returns how many
// dependency-blocked intents that reopens.
func (s *ExplorationStore) ConfirmFact(factID int64) (int, error) {
	n, err := s.GetNode(factID)
	if err != nil || n == nil || n.Kind != KindFact {
		return 0, errors.New("fact not found")
	}
	if _, err := s.db.Exec(`UPDATE exploration_nodes SET state='confirmed', content_version=content_version+1 WHERE id=$1 AND exploration_id=$2`, factID, s.expID); err != nil {
		return 0, err
	}
	return s.ReopenSatisfiedDependencyBlocks()
}
