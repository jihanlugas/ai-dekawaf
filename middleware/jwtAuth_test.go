package middleware

import "testing"

func TestGetRoleName(t *testing.T) {
	cases := map[int64]string{
		1:   "Owner",
		2:   "Member",
		3:   "Customer-Care",
		99:  "Superadmin",
		100: "GodMode",
		0:   "",
		4:   "",
		-1:  "",
	}
	for id, want := range cases {
		got := GetRoleName(id)
		if got != want {
			t.Errorf("GetRoleName(%d) = %q, want %q", id, got, want)
		}
	}
}
