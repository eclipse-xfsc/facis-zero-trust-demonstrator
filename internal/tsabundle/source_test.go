package tsabundle

import "testing"

func TestSourceCoordinates(t *testing.T) {
	c := Coordinates{Repository: "policies", Group: "facis", Name: "admission", Version: "1.0"}
	if got, err := SourceCoordinates("http://tsa.test:8080" + c.SourcePath()); err != nil || got != c {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, bad := range []string{"", "http://tsa.test/policy/a/b/c/1.0/evaluation", "http://tsa.test/policy/a/b/c/source", "http://tsa.test/x/a/b/c/1.0/source",
		"http://tsa.test/policy/a/b/../1.0/source", "http://tsa.test/policy/a/b/c d/1.0/source", "://"} {
		if got, err := SourceCoordinates(bad); err == nil {
			t.Errorf("%q: %+v", bad, got)
		}
	}
}
