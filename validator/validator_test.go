package validator

import "testing"

func TestPasswordComplexity(t *testing.T) {
	cases := map[string]bool{
		"Abcdefghij1!":    true,  // upper, lower, digit, punctuation
		"Abcdefghij1+":    true,  // symbol counts as special
		"Ébcdefghij1!":    true,  // non-ASCII upper
		"Ab1! with space": true,  // spaces are allowed but do not count
		"abcdefghij1!":    false, // no upper
		"ABCDEFGHIJ1!":    false, // no lower
		"Abcdefghijk!":    false, // no digit
		"Abcdefghij12":    false, // no special
		"Abcdefghij 1":    false, // space is not special
		"Ab1!":            false, // shorter than 12
		"":                false,
	}
	for password, want := range cases {
		got := Validator.Var(password, "passwdComplex") == nil
		if got != want {
			t.Errorf("passwdComplex(%q) = %v, want %v", password, got, want)
		}
	}
}
