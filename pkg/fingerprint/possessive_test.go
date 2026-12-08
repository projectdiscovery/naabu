package fingerprint

import "testing"

func TestConvertPossessiveQuantifiers(t *testing.T) {
	tests := []struct{ in, want string }{
		{`abc`, `abc`},
		{`a+b`, `a+b`},
		{`\d++x`, `(?>\d+)x`},
		{`\S++.*`, `(?>\S+).*`},
		{`a*+b`, `(?>a*)b`},
		{`a?+b`, `(?>a?)b`},
		{`[\w._-]++$`, `(?>[\w._-]+)$`},
		{`([\d.]++)`, `((?>[\d.]+))`},
		{`(?:ab)++c`, `(?>(?:ab)+)c`},
		{`[\w\-]{1,15}+x`, `(?>[\w\-]{1,15})x`},
		{`\x41++`, `(?>\x41+)`},
		{`a+?b`, `a+?b`},
		{`a{2}b`, `a{2}b`},
		{`[+]+`, `[+]+`},
		{`\++`, `\++`},
	}
	for _, tt := range tests {
		if got := convertPossessiveQuantifiers(tt.in); got != tt.want {
			t.Errorf("convertPossessiveQuantifiers(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseMatchPossessiveQuantifier(t *testing.T) {
	m, err := parseMatch(`ftp m|^220-MegaBit Gear (\S++).*FTP server ready| p/MegaBit/ v/$1/`)
	if err != nil {
		t.Fatalf("parseMatch: %v", err)
	}
	got := FindSubmatch(m.Pattern, []byte("220-MegaBit Gear 1.2.3 hello FTP server ready"))
	if len(got) < 2 || got[1] != "1.2.3" {
		t.Fatalf("submatches = %q, want group 1 = 1.2.3", got)
	}
	// Possessive semantics: the atomic group never gives characters back.
	m, err = parseMatch(`x m|^a++a| p/x/`)
	if err != nil {
		t.Fatalf("parseMatch: %v", err)
	}
	if ok, _ := m.Pattern.MatchString("aaaa"); ok {
		t.Fatal("^a++a must not match aaaa")
	}
}
