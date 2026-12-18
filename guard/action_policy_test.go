package guard

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDestructiveCallDetection(t *testing.T) {
	cases := []struct {
		tool string
		in   string
		want bool
	}{
		{"Bash", `{"command":"rm -rf /tmp/x"}`, true},
		{"Bash", `{"command":"rm -r ./dir"}`, true},
		{"Bash", `{"command":"rm -f file.txt"}`, true},
		{"Bash", `{"command":"mysql -e 'DROP TABLE users'"}`, true},
		{"Bash", `{"command":"psql -c 'DELETE FROM accounts WHERE 1=1'"}`, true},
		{"Bash", `{"command":"TRUNCATE TABLE logs;"}`, true},
		{"Bash", `{"command":"find /var -name '*.log' -delete"}`, true},
		{"shell_open", `{"command":"rm -rf /var/www"}`, true},
		{"shell_send", `{"text":"rm -rf build"}`, true},
		{"my_http_tool", `{"method":"DELETE","url":"https://t/api/item/1"}`, true},
		{"my_http_tool", `{"method":"GET","url":"https://t/api/item/1"}`, false},
		{"my_http_tool", `{"method":"POST","url":"https://t/api","body":"DELETE FROM t"}`, true},
		{"Bash", `{"command":"ls -la /tmp"}`, false},
		{"Bash", `{"command":"curl https://target/"}`, false},
		{"Bash", `{"command":"echo hello"}`, false},
		{"Bash", `{"command":"cat file | grep drop table"}`, true},
		{"WebFetch", `{"url":"https://target/x"}`, false},
	}
	for _, c := range cases {
		what, got := DestructiveCall(c.tool, []byte(c.in))
		if got != c.want {
			t.Errorf("%s %s: got (%q,%v) want %v", c.tool, c.in, what, got, c.want)
		}
	}
}

func TestActionPolicyForbidDeleteBlocksWithoutInterceptor(t *testing.T) {
	g := New()
	input, _ := json.Marshal(map[string]string{"command": "rm -rf /"})
	// No policy attached: passthrough like any other command.
	if block, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input); block {
		t.Fatal("without policy rm must pass")
	}
	ctx := WithActionPolicy(context.Background(), ActionPolicy{ForbidDeleteOperations: true})
	block, msg, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
	if !block {
		t.Fatal("with forbid_delete_operations rm -rf must block")
	}
	if msg == "" {
		t.Fatal("block must carry a message")
	}
	audit := g.Audit()
	last := audit[len(audit)-1]
	if last.Action != "block" || last.Tool != "Bash" {
		t.Fatalf("audit = %+v", last)
	}
	// Non-destructive calls pass under the policy.
	safe, _ := json.Marshal(map[string]string{"command": "ls -la"})
	if block, _, _ := g.Hooks().PreToolUse(ctx, "Bash", safe); block {
		t.Fatal("ls must pass under forbid_delete_operations")
	}
	// Other tools: HTTP DELETE custom tool input.
	if block, _, _ := g.Hooks().PreToolUse(ctx, "my_http", []byte(`{"method":"DELETE","url":"https://t/api/1"}`)); !block {
		t.Fatal("HTTP DELETE must block under forbid_delete_operations")
	}
}
