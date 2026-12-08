package fingerprint

import "testing"

func TestExtractRegexLiteralPrefix(t *testing.T) {
	tests := []struct {
		pattern  string
		prefix   string
		anchored bool
	}{
		{`^SSH-`, "SSH-", true},
		{`^SSH-([\d.]+)`, "SSH-", true},
		{`a\.b`, "a.b", false},
		{`^\x41\x42C`, "ABC", true},
		// Quantifiers that allow zero repetitions make the last atom optional.
		{`^ab*c`, "a", true},
		{`^ab?c`, "a", true},
		{`^ab{0,2}c`, "a", true},
		{`^ab{2}c`, "a", true},
		{`^ab{2,}c`, "a", true},
		{`^\x41*B`, "", true},
		{`^foo\x00?bar`, "foo", true},
		// + requires at least one repetition, so the atom stays.
		{`^ab+c`, "ab", true},
		// A brace that is not a quantifier is not special.
		{`^a{b`, "a", true},
		// Top-level alternation: no common required prefix.
		{`foo|bar`, "", false},
		{`^foo|bar`, "", false},
		{`^foo(a|b)`, "foo", true},
		{`^foo[|]bar`, "foo", true},
		{`^foo\|bar`, "foo|bar", true},
		// Control escapes map to their bytes.
		{`^a\fb`, "a\fb", true},
		{`^a\vb`, "a\vb", true},
		{`^a\ab`, "a\ab", true},
		{`^a\eb`, "a\x1bb", true},
		// Unknown letter escapes stop extraction.
		{`^a\pLb`, "a", true},
	}
	for _, tt := range tests {
		got, anchored := extractRegexLiteralPrefix(tt.pattern)
		if string(got) != tt.prefix || anchored != tt.anchored {
			t.Errorf("extractRegexLiteralPrefix(%q) = (%q, %v), want (%q, %v)",
				tt.pattern, got, anchored, tt.prefix, tt.anchored)
		}
	}
}

// The prefix pre-filter must never reject a response the regex would match.
func TestPrefixFilterNeverRejectsRealMatch(t *testing.T) {
	tests := []struct {
		line     string
		response string
	}{
		{`match x m|^ab*c| p/x/`, "ac"},
		{`match x m|^ab?c| p/x/`, "ac"},
		{`match x m|^ab{0,2}c| p/x/`, "ac"},
		{`match x m%foo|bar% p/x/`, "bar"},
		{`match x m%^foo|bar% p/x/`, "bar"},
		{`match x m|^a\fb| p/x/`, "a\fb"},
	}
	for _, tt := range tests {
		m, err := parseMatch(tt.line[len("match "):])
		if err != nil {
			t.Fatalf("parseMatch(%q): %v", tt.line, err)
		}
		ok, err := m.Pattern.MatchString(bytesToLatin1([]byte(tt.response)))
		if err != nil || !ok {
			t.Fatalf("test setup: regex %q should match %q (ok=%v err=%v)", m.PatternStr, tt.response, ok, err)
		}
		if !m.prefixMatches(bytesToLatin1([]byte(tt.response))) {
			t.Errorf("prefix %q (anchored=%v) wrongly rejects %q for pattern %q",
				m.literalPrefix, m.prefixAnchored, tt.response, m.PatternStr)
		}
	}
}
