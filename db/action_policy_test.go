package db

import (
	"strconv"
	"testing"
)

func TestActionPolicyRoundtripAndValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTask("policy test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	// Default: zero policy, not an error.
	p, err := store.GetActionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsZero() || p.Summary() != "" {
		t.Fatalf("default policy = %+v", p)
	}
	p = ActionPolicy{
		AllowCredentialSpray: true, MaxCredsSprayedPerHour: 10, AllowOnChainBroadcast: true,
		MaxTxValueUSD: 5, CustomerAuthorizationSigned: true, ForbidDeleteOperations: true,
		ForbidMassPIIReads: true, MaxScanDurationHours: 2, MaxScanCostUSD: 12.5,
		OneLiveAccountMax: 1, AvoidPaidOrders: true, C2Host: "oob.example.com", C2Ports: []int{80, 443},
		AllowOriginProbe: true, AllowCFBypass: true,
	}
	if err := store.SetActionPolicy(p, "test"); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetActionPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxCredsSprayedPerHour != 10 || got.C2Host != "oob.example.com" || len(got.C2Ports) != 2 ||
		got.MaxScanCostUSD != 12.5 || got.MaxScanDurationHours != 2 || !got.ForbidDeleteOperations || !got.AllowOnChainBroadcast {
		t.Fatalf("roundtrip = %+v", got)
	}
	if got.Summary() == "" {
		t.Fatal("summary empty")
	}
	byTask, err := d.GetActionPolicyByTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if byTask.OneLiveAccountMax != 1 || !byTask.AvoidPaidOrders {
		t.Fatalf("by task = %+v", byTask)
	}

	bad := []ActionPolicy{
		{MaxCredsSprayedPerHour: -1},
		{MaxTxValueUSD: -0.5},
		{MaxScanCostUSD: -1},
		{MaxScanDurationHours: -1},
		{OneLiveAccountMax: -1},
		{C2Host: "https://evil.example/path"},
		{C2Host: "bad host"},
		{C2Ports: []int{0}},
		{C2Ports: []int{70000}},
	}
	for i, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("case %d (%+v): want validation error", i, b)
		}
		if err := store.SetActionPolicy(b, "test"); err == nil {
			t.Errorf("case %d: SetActionPolicy should reject", i)
		}
	}
	// Valid hostname/IP inputs.
	for _, h := range []string{"127.0.0.1", "10.0.0.5", "oob-test.example.org"} {
		if err := (ActionPolicy{C2Host: h, C2Ports: []int{53, 65535}}).Validate(); err != nil {
			t.Errorf("host %q: %v", h, err)
		}
	}
	// Task lookup for unknown id returns zero policy.
	if z, err := d.GetActionPolicyByTask(999999999); err != nil || !z.IsZero() {
		t.Fatalf("unknown task = %+v %v", z, err)
	}
	if _, err := strconv.Atoi("1"); err != nil {
		t.Fatal(err)
	}
}
