package keymap

import (
	"strings"
	"testing"
)

func TestNoDuplicateOrShadowedKeys(t *testing.T) {
	all := map[string]Action{}
	for _, b := range Bindings {
		for _, k := range b.Keys {
			if prev, ok := all[k]; ok {
				t.Errorf("key %q bound to both %s and %s", k, prev, b.Action)
			}
			all[k] = b.Action
		}
	}
	// A full binding that is also the prefix of a longer one would never fire the longer one
	for k := range all {
		for other := range all {
			if strings.HasPrefix(other, k+" ") {
				t.Errorf("%q shadows %q", k, other)
			}
		}
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		seq    []string
		action Action
		match  Match
	}{
		{[]string{"j"}, Down, Full},
		{[]string{"g"}, "", Partial},
		{[]string{"g", "g"}, Top, Full},
		{[]string{Leader}, "", Partial},
		{[]string{Leader, "f"}, "", Partial},
		{[]string{Leader, "f", "k"}, ToggleKev, Full},
		{[]string{Leader, "z"}, "", None},
		{[]string{"z"}, "", None},
	}
	for _, tt := range tests {
		action, match := Lookup(tt.seq)
		if action != tt.action || match != tt.match {
			t.Errorf("Lookup(%q) = %q, %v; want %q, %v", tt.seq, action, match, tt.action, tt.match)
		}
	}
}
