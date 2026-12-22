package agent

import (
	"strings"
	"testing"
)

func TestNewChallengeIsRandomAndReversible(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		ch, err := NewChallenge()
		if err != nil {
			t.Fatalf("NewChallenge: %v", err)
		}
		if len(ch.Nonce) != 6 {
			t.Fatalf("nonce length = %d, want 6: %q", len(ch.Nonce), ch.Nonce)
		}
		if ch.Expected != reverse(ch.Nonce) {
			t.Fatalf("expected %q is not reverse of nonce %q", ch.Expected, ch.Nonce)
		}
		if ch.Nonce == ch.Expected {
			t.Fatalf("palindrome nonce %q makes a trivial challenge", ch.Nonce)
		}
		seen[ch.Nonce] = true
	}
	if len(seen) < 45 {
		t.Fatalf("only %d/50 unique nonces — randomness looks weak", len(seen))
	}
}

func TestChallengeVerifyReply(t *testing.T) {
	ch := Challenge{Nonce: "a3f9c2", Expected: "2c9f3a"}
	cases := []struct {
		name  string
		reply string
		want  bool
	}{
		{"bare answer", "2c9f3a", true},
		{"with prose", "答案是 2c9f3a。", true},
		{"uppercase", "2C9F3A", true},
		{"quoted", "\"2c9f3a\"", true},
		{"code fence", "```\n2c9f3a\n```", true},
		{"fixed OK decoy", "OK", false},
		{"fixed PONG decoy", "PONG", false},
		{"wrong order", "a3f9c2", false},
		{"empty", "", false},
		{"answer with surrounding noise", "x2c9f3ax", true}, // non-hex chars are separators, answer token survives
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ch.VerifyReply(tc.reply); got != tc.want {
				t.Fatalf("VerifyReply(%q) = %v, want %v", tc.reply, got, tc.want)
			}
		})
	}
}

func TestProbeSystemPromptAvoidsARTEXStrings(t *testing.T) {
	ch := Challenge{Nonce: "a3f9c2", Expected: "2c9f3a"}
	p := probeSystemPrompt(ch)
	if !strings.Contains(p, ch.Nonce) {
		t.Fatalf("probe prompt missing nonce: %q", p)
	}
	for _, bad := range []string{"Reply with exactly", "PONG", "Reply with exactly: OK"} {
		if strings.Contains(p, bad) {
			t.Fatalf("probe prompt contains ARTEX fingerprint %q — self-doxxing risk: %q", bad, p)
		}
	}
}
