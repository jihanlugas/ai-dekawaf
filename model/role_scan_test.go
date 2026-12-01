package model

import (
	"database/sql"
	"testing"
)

func TestPrivilegesScan(t *testing.T) {
	const privileges = `[{"name":"waf","editor":true}]`
	const adminPrivileges = `[{"name":"waf","role":"admin"}]`
	cases := []struct {
		name    string
		target  sql.Scanner
		value   any
		wantErr bool
	}{
		{"Privilages from bytes", &Privilages{}, []byte(privileges), false},
		{"Privilages from string", &Privilages{}, privileges, false},
		{"Privilages from int", &Privilages{}, 42, true},
		{"AdminPrivileges from bytes", &AdminPrivileges{}, []byte(adminPrivileges), false},
		{"AdminPrivileges from string", &AdminPrivileges{}, adminPrivileges, false},
		{"AdminPrivileges from int", &AdminPrivileges{}, 42, true},
	}
	for _, tc := range cases {
		err := tc.target.Scan(tc.value)
		if tc.wantErr {
			if err == nil || err.Error() != "type assertion failed" {
				t.Errorf("%s: error = %v, want type assertion failed", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
	}

	var p Privilages
	err := p.Scan(privileges)
	if err != nil || len(p) != 1 || p[0].Name != "waf" || !p[0].Editor {
		t.Errorf("Privilages decoded = %+v, err %v", p, err)
	}
	var a AdminPrivileges
	err = a.Scan(adminPrivileges)
	if err != nil || len(a) != 1 || a[0].Name != "waf" || a[0].Role != "admin" {
		t.Errorf("AdminPrivileges decoded = %+v, err %v", a, err)
	}
}
