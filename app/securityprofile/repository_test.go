package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/request"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

func TestPageOrder(t *testing.T) {
	cases := []struct {
		field, order string
		wantColumn   string
		wantDesc     bool
		wantErr      bool
	}{
		{field: "", order: "", wantColumn: "created_at", wantDesc: true},
		{field: "name", order: "ASC", wantColumn: "name", wantDesc: false},
		{field: "created_at", order: "sideways", wantColumn: "created_at", wantDesc: true},
		{field: "enforcement_mode", order: "desc", wantColumn: "enforcement_mode", wantDesc: true},
		{field: "f5_key_path", wantErr: true},
		{field: "name desc", wantErr: true},
		{field: "id --", wantErr: true},
		{field: "createdAt", wantErr: true},
	}
	for _, tc := range cases {
		got, err := pageOrder(tc.field, tc.order)
		if tc.wantErr {
			if !errors.Is(err, constant.ErrInvalidSortField) {
				t.Errorf("pageOrder(%q) error = %v, want ErrInvalidSortField", tc.field, err)
			}
			continue
		}
		want := clause.OrderByColumn{Column: clause.Column{Name: tc.wantColumn}, Desc: tc.wantDesc}
		if err != nil || got != want {
			t.Errorf("pageOrder(%q, %q) = %+v, %v; want %+v", tc.field, tc.order, got, err, want)
		}
	}
}

type sqlCapture struct {
	logger.Interface
	sql []string
}

func (s *sqlCapture) LogMode(logger.LogLevel) logger.Interface { return s }

func (s *sqlCapture) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	query, _ := fc()
	s.sql = append(s.sql, query)
}

// dryRunRepository renders SQL without a database. GORM keeps the built SQL
// between statements in dry-run mode, so it is reset before each query as a
// real run does.
func dryRunRepository(t *testing.T) (*repository, *sqlCapture) {
	t.Helper()
	capture := &sqlCapture{}
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 port=1 sslmode=disable"}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: capture})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Callback().Query().Before("gorm:query").Register("test:reset_sql", func(tx *gorm.DB) {
		tx.Statement.SQL.Reset()
		tx.Statement.Vars = nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &repository{db: db}, capture
}

func TestPageSortsByQuotedAllowedColumn(t *testing.T) {
	r, capture := dryRunRepository(t)
	req := request.PageSecurityProfile{ProjectID: "project"}
	req.SortField, req.SortOrder = "name", "asc"

	_, _, err := r.Page(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.sql) != 2 {
		t.Fatalf("queries = %q, want count and select", capture.sql)
	}
	if !strings.Contains(capture.sql[1], `ORDER BY "name" LIMIT`) {
		t.Fatalf("select = %s, want ORDER BY \"name\"", capture.sql[1])
	}
}

func TestPageRejectsUnknownSortFieldWithoutQuerying(t *testing.T) {
	r, capture := dryRunRepository(t)
	req := request.PageSecurityProfile{ProjectID: "project"}
	req.SortField = "f5_key_path"

	_, _, err := r.Page(req)
	if !errors.Is(err, constant.ErrInvalidSortField) {
		t.Fatalf("error = %v, want ErrInvalidSortField", err)
	}
	if len(capture.sql) != 0 {
		t.Fatalf("queries = %q, want none", capture.sql)
	}
}
