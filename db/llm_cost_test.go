package db

import (
	"fmt"
	"testing"
	"time"
)

func TestTaskCostUSDPricesTokensAndMarksIncomplete(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("cost test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID))
		d.DeleteTask(task.ID)
	}()
	tid := fmt.Sprint(task.ID)
	name := fmt.Sprintf("cost-prof-%d", time.Now().UnixNano())
	// Priced profile: $2/M input, $10/M output, $0.5/M cache read/write.
	pid, err := d.SaveProfile(&LLMProfile{Name: name, Format: "openai", Model: "m1", APIKey: "sk-test", PriceInputPerM: 2, PriceOutputPerM: 10, PriceCacheReadPerM: 0.5, PriceCacheWritePerM: 0.5})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	// 1M input of which 400k cache read and 100k cache write (fresh 500k),
	// 200k output.
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: tid, Worker: "planner", Model: "m1", ProfileName: name, InputTokens: 1_000_000, OutputTokens: 200_000, CacheRead: 400_000, CacheWrite: 100_000}); err != nil {
		t.Fatal(err)
	}
	cost, err := d.TaskCostUSD(tid)
	if err != nil {
		t.Fatal(err)
	}
	if cost.Incomplete {
		t.Fatalf("all rows priced, want complete: %+v", cost)
	}
	// 500_000 fresh * $2/M = 1.00; 200_000 out * $10/M = 2.00;
	// 400_000 read * $0.5/M = 0.20; 100_000 write * $0.5/M = 0.05 -> 3.25
	if diff := cost.USD - 3.25; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("usd = %v, want 3.25 (%+v)", cost.USD, cost)
	}
	var priced bool
	for _, m := range cost.ByModel {
		if m.ProfileName == name && m.Priced && m.FreshInputTokens == 500_000 {
			priced = true
		}
	}
	if !priced {
		t.Fatalf("priced row missing: %+v", cost.ByModel)
	}
	// Unknown profile: unpriced -> incomplete, total keeps the priced part.
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: tid, Worker: "planner", Model: "m1", ProfileName: "nope-" + name, InputTokens: 1000, OutputTokens: 100}); err != nil {
		t.Fatal(err)
	}
	cost, err = d.TaskCostUSD(tid)
	if err != nil {
		t.Fatal(err)
	}
	if !cost.Incomplete || cost.USD != 3.25 {
		t.Fatalf("unpriced row: cost = %+v", cost)
	}
}
