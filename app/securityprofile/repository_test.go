package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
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
		{field: "node_address", order: "asc", wantColumn: "node_address", wantDesc: false},
		{field: "address", wantErr: true},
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

// Every list filter must refer to a real column; a filter on a missing
// column makes the query fail. All filter fields are set via reflection so
// new filters are covered automatically.
func TestPageFiltersUseExistingColumns(t *testing.T) {
	r, capture := dryRunRepository(t)
	req := request.PageSecurityProfile{}
	value := reflect.ValueOf(&req).Elem()
	for i := 0; i < value.NumField(); i++ {
		field := value.Field(i)
		switch {
		case value.Type().Field(i).Anonymous:
			continue // Paging: page, limit and sorting
		case field.Kind() == reflect.String:
			field.SetString("1")
		case field.Type() == reflect.TypeOf((*bool)(nil)):
			field.Set(reflect.ValueOf(new(bool)))
		default:
			t.Fatalf("unhandled filter field %s of type %s", value.Type().Field(i).Name, field.Type())
		}
	}

	_, _, err := r.Page(req)
	if err != nil {
		t.Fatal(err)
	}
	profileSchema, err := schema.Parse(&model.SecurityProfile{}, &sync.Map{}, r.db.NamingStrategy)
	if err != nil {
		t.Fatal(err)
	}
	columns := regexp.MustCompile(`\b([a-z_]+) (?:=|ILIKE) `).FindAllStringSubmatch(capture.sql[0], -1)
	if len(columns) == 0 {
		t.Fatalf("no filter columns found in %s", capture.sql[0])
	}
	for _, m := range columns {
		if _, ok := profileSchema.FieldsByDBName[m[1]]; !ok {
			t.Errorf("filter uses column %q, which security_profiles does not have", m[1])
		}
	}
}
