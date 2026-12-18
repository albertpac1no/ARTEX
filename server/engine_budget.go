package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// policyNow is the clock used for action-policy duration limits (overridable in tests).
var policyNow = time.Now

// Hierarchical run budgets (agent/budget.go), off unless an ARTEX_*_BUDGET_* env
// var is set. Every helper here is a no-op when budgetFor returns nil.

// budgetFor returns the task's budget ledger, created on first use from the env;
// nil when no budget is configured (passthrough).
func (e *Engine) budgetFor(taskID string) (*agent.BudgetLedger, error) {
	if v, ok := e.budgets.Load(taskID); ok {
		return v.(*agent.BudgetLedger), nil
	}
	taskBudget, intentBudget := agent.BudgetsFromEnv()
	usdCap := e.usdCapForTask(taskID)
	pol := e.actionPolicyForTask(taskID)
	created := agent.NewBudgetLedgerWithLimits(taskBudget, intentBudget, usdCap, pol.MaxScanDurationHours > 0 || pol.MaxScanCostUSD > 0)
	if err := e.seedBudget(taskID, created); err != nil {
		// Leave the cache empty so a later successful read can restore the total.
		log.Printf("[budget] task %s: %v", taskID, err)
		return nil, err
	}
	v, _ := e.budgets.LoadOrStore(taskID, created)
	return v.(*agent.BudgetLedger), nil
}

// seedBudget rebuilds spent tokens and turns from llm_usage for every new
// ledger. budgetFor calls it on first use, and again after resetSettledRun or
// StopTask deletes the ledger in this same process. The in-memory sink runs
// before the row is inserted, so a call that happens after this seed is
// counted once. A nil ledger means no budget is configured and nothing is read.
// The restore does not rebuild per-worker averages, so the next worker estimate
// starts from the defaults until a worker finishes against this ledger.
func (e *Engine) seedBudget(taskID string, ledger *agent.BudgetLedger) error {
	if ledger == nil || e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return nil
	}
	tokens, turns, err := e.m.pg.TaskLLMSpend(taskID)
	if err != nil {
		return fmt.Errorf("cannot restore spend from llm_usage: %w", err)
	}
	cost, cerr := e.m.pg.TaskCostUSD(taskID)
	if cerr != nil {
		return fmt.Errorf("cannot restore usd spend from llm_usage: %w", cerr)
	}
	if tokens > 0 || turns > 0 {
		ledger.RestoreSpend(agent.Spend{Tokens: tokens, Turns: turns})
		log.Printf("[budget] task %s restored %d tokens / %d turns from llm_usage", taskID, tokens, turns)
	}
	if cost.USD > 0 {
		ledger.SetUSDSpent(cost.USD)
		log.Printf("[budget] task %s restored $%.4f usd spend from llm_usage", taskID, cost.USD)
	}
	return nil
}

// actionPolicyForTask loads the task's typed action policy (zero policy when
// unset or on any error).
func (e *Engine) actionPolicyForTask(taskID string) db.ActionPolicy {
	if e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return db.ActionPolicy{}
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || n <= 0 {
		return db.ActionPolicy{}
	}
	p, err := e.m.pg.GetActionPolicyByTask(n)
	if err != nil {
		log.Printf("[budget] task %s action policy: %v", taskID, err)
		return db.ActionPolicy{}
	}
	return p
}

// usdCapForTask resolves the per-task USD ceiling: the smallest positive of
// the task's budget_usd, the action policy's max_scan_cost_usd and
// ARTEX_TASK_BUDGET_USD (0 = unlimited, the default).
func (e *Engine) usdCapForTask(taskID string) float64 {
	capUSD := 0.0
	take := func(v float64) {
		if v > 0 && (capUSD == 0 || v < capUSD) {
			capUSD = v
		}
	}
	if e != nil && e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t != nil {
			take(t.BudgetUSD)
		}
	}
	take(e.actionPolicyForTask(taskID).MaxScanCostUSD)
	if v := strings.TrimSpace(os.Getenv("ARTEX_TASK_BUDGET_USD")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			take(f)
		}
	}
	return capUSD
}

// policyDeadlineExceeded reports whether the action policy's
// max_scan_duration_hours has elapsed since the task first ran (falling back
// to its creation time). The task's own timeout_seconds deadline is handled by
// the timeout coordinator separately.
func (e *Engine) policyDeadlineExceeded(taskID string) bool {
	pol := e.actionPolicyForTask(taskID)
	if pol.MaxScanDurationHours <= 0 || e == nil || e.m == nil {
		return false
	}
	t, ok := e.m.Task(taskID)
	if !ok || t == nil {
		return false
	}
	start := t.FirstRunAt
	if start <= 0 {
		start = t.CreatedAt
	}
	if start <= 0 {
		return false
	}
	deadline := time.Unix(start, 0).Add(time.Duration(pol.MaxScanDurationHours) * time.Hour)
	return policyNow().After(deadline)
}

// refreshUSDBudget updates the ledger's USD spend from the priced llm_usage
// ledger before a budget decision. Errors are logged and keep the old value.
func (e *Engine) refreshUSDBudget(taskID string, l *agent.BudgetLedger) {
	if l == nil || e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	cost, err := e.m.pg.TaskCostUSD(taskID)
	if err != nil {
		log.Printf("[budget] task %s usd refresh: %v", taskID, err)
		return
	}
	l.SetUSDSpent(cost.USD)
}

// budgetStop is the enforcement point of a planner round: it logs the remaining
// budget and, once no planner+worker cycle can be afforded any more, starts the
// forced wrap-up (exactly once: the settle sequence with the budget words) and
// returns the ledger used for the decision and whether the round must stop.
func (e *Engine) refreshPolicyDeadline(taskID string, l *agent.BudgetLedger) {
	if l == nil || e == nil {
		return
	}
	l.SetDeadlineExceeded(e.policyDeadlineExceeded(taskID))
}

func (e *Engine) budgetStop(ctx context.Context, t *Task) (*agent.BudgetLedger, bool) {
	l, err := e.budgetFor(t.ID)
	if err != nil {
		return nil, true // unknown spend blocks this round without settling the task
	}
	if l == nil {
		return nil, false
	}
	e.refreshUSDBudget(t.ID, l)
	e.refreshPolicyDeadline(t.ID, l)
	st := l.State()
	log.Printf("[budget] task %s planner round: %s", t.ID, st.Line())
	if st.Plan {
		return l, false
	}
	if l.BeginWrapup() {
		if st.DeadlineExceeded {
			log.Printf("[budget] task %s exceeded action-policy max_scan_duration_hours, forced wrap-up", t.ID)
		} else {
			log.Printf("[budget] task %s cannot afford another planner+worker cycle (planner estimate %d tokens / %d turns, worker estimate %d tokens / %d turns), forced wrap-up",
				t.ID, st.PlannerEstimate.Tokens, st.PlannerEstimate.Turns, st.Estimate.Tokens, st.Estimate.Turns)
		}
		e.settleTask(ctx, t, true)
	}
	return l, true
}

// budgetRoundCtx attaches a planner round's budget (the one-line remaining
// budget, the wrap-up flag, and its per-round meter) and meters the round's
// own calls into both the round meter and the task ledger.
func budgetRoundCtx(ctx context.Context, l *agent.BudgetLedger, wrapup bool) context.Context {
	if l == nil {
		return ctx
	}
	m := l.StartPlannerRound(wrapup)
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), WrapUp: wrapup, Meter: m})
	return llmrec.WithUsageSink(ctx, m.Record)
}

// budgetBlocksClaim reports whether a worker must not claim a new intent: the
// remaining task budget is below one worker's cost estimate, or the wrap-up started.
func (e *Engine) budgetBlocksClaim(taskID string) bool {
	l, err := e.budgetFor(taskID)
	if err != nil {
		return true
	}
	e.refreshUSDBudget(taskID, l)
	e.refreshPolicyDeadline(taskID, l)
	return l != nil && !l.State().Dispatch
}

// checkPlanBudget distinguishes an exhausted budget from a failed restore.
func (e *Engine) checkPlanBudget(taskID string) error {
	l, err := e.budgetFor(taskID)
	if err != nil {
		return err
	}
	e.refreshUSDBudget(taskID, l)
	e.refreshPolicyDeadline(taskID, l)
	if l != nil && !l.State().Plan {
		return fmt.Errorf("task %s run budget is exhausted", taskID)
	}
	return nil
}

// budgetIntent opens the meter of one worker run: ctx meters its calls and
// clamps its turns; the returned meter feeds the tool hook. nil = no budget.
func budgetIntent(ctx context.Context, l *agent.BudgetLedger) (context.Context, *agent.IntentMeter) {
	if l == nil {
		return ctx, nil
	}
	m := l.StartIntent()
	return llmrec.WithUsageSink(agent.WithIntentMeter(ctx, m), m.Record), m
}
