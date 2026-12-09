package runner

import "testing"

// CSVHeaders kept its result in a package-level slice, so once any call had
// added a column, a later call with that column excluded still returned it:
// the exclusion was silently ignored and the column order depended on call
// history.
func TestCSVHeadersRespectExclusionsAfterReuse(t *testing.T) {
	r := &Result{}
	if _, err := r.CSVHeaders(nil); err != nil {
		t.Fatalf("CSVHeaders: %v", err)
	}

	got, err := r.CSVHeaders([]string{"host"})
	if err != nil {
		t.Fatalf("CSVHeaders: %v", err)
	}
	for _, h := range got {
		if h == "host" {
			t.Fatalf("CSVHeaders with host excluded still returned it: %v", got)
		}
	}

	// The row must have exactly the columns the header has.
	fields, err := (&Result{Host: "example.com", IP: "93.184.216.34"}).CSVFields([]string{"host"})
	if err != nil {
		t.Fatalf("CSVFields: %v", err)
	}
	if len(fields) != len(got) {
		t.Fatalf("CSVFields returned %d fields for %d headers", len(fields), len(got))
	}
}
