package securityprofile

import (
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"strings"
	"testing"

	"gorm.io/gorm"
)

// resetEverySQL makes the dry-run repository render each write on its own,
// without the transaction GORM opens around writes, which needs a database.
func resetEverySQL(t *testing.T, r *repository) {
	t.Helper()
	r.db = r.db.Session(&gorm.Session{SkipDefaultTransaction: true})
	reset := func(tx *gorm.DB) {
		tx.Statement.SQL.Reset()
		tx.Statement.Vars = nil
	}
	callbacks := r.db.Callback()
	for name, err := range map[string]error{
		"create": callbacks.Create().Before("gorm:create").Register("test:reset_create", reset),
		"update": callbacks.Update().Before("gorm:update").Register("test:reset_update", reset),
		"delete": callbacks.Delete().Before("gorm:delete").Register("test:reset_delete", reset),
	} {
		if err != nil {
			t.Fatalf("register %s reset: %v", name, err)
		}
	}
}

// Save runs on profiles loaded before a long F5 operation; it must not write
// back whitelist columns the worker changed in the meantime.
func TestSaveLeavesWhitelistColumnsOut(t *testing.T) {
	r, capture := dryRunRepository(t)
	resetEverySQL(t, r)
	err := r.Save(model.SecurityProfile{ID: "p1", Name: "n", WhitelistState: model.WhitelistStateEnforced})
	if err != nil {
		t.Fatal(err)
	}
	sql := strings.Join(capture.sql, "\n")
	if !strings.Contains(sql, `"name"`) {
		t.Fatalf("save did not write the profile: %s", sql)
	}
	for _, column := range whitelistColumns {
		if strings.Contains(sql, `"`+column+`"`) {
			t.Errorf("save writes %s: %s", column, sql)
		}
	}
}

func TestLearnWhitelistIPsSkipsKnownIPs(t *testing.T) {
	r, capture := dryRunRepository(t)
	resetEverySQL(t, r)
	_, err := r.LearnWhitelistIPs("p1", []string{"192.0.2.7", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	sql := capture.sql[len(capture.sql)-1]
	if !strings.Contains(sql, `INSERT INTO "dekawaf"."whitelist_ips"`) ||
		!strings.Contains(sql, `ON CONFLICT ("security_profile_id","ip_address") DO NOTHING`) {
		t.Fatalf("insert = %s", sql)
	}
}

func TestPageWhitelistIPsSearchesIPAddress(t *testing.T) {
	r, capture := dryRunRepository(t)
	req := request.PageWhitelistIP{Search: "192.0"}
	req.Page = 2
	_, _, err := r.PageWhitelistIPs("p1", req)
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.sql) != 2 {
		t.Fatalf("queries = %q", capture.sql)
	}
	for _, want := range []string{"security_profile_id = 'p1'", "ip_address ILIKE '%192.0%'", `"deleted_at" IS NULL`, "LIMIT 10 OFFSET 10"} {
		if !strings.Contains(capture.sql[1], want) {
			t.Errorf("select missing %q: %s", want, capture.sql[1])
		}
	}
}
