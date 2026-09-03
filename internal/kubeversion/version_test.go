package kubeversion

import "testing"

func TestParseAndCompare(t *testing.T) {
	version, err := Parse("v1.30.2")
	if err != nil {
		t.Fatal(err)
	}
	if version.String() != "1.30.2" {
		t.Fatalf("unexpected version: %s", version.String())
	}
	if !version.AtLeast(MustParse("1.29")) {
		t.Fatal("expected 1.30.2 to be at least 1.29")
	}
}

func TestParseRejectsInvalidVersion(t *testing.T) {
	for _, value := range []string{"1", "two.three", "2.0", "1.2.3.4"} {
		if _, err := Parse(value); err == nil {
			t.Fatalf("expected %q to be rejected", value)
		}
	}
}
