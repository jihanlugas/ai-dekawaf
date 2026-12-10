package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/model"
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type deleteProfileRepo struct {
	Repository
	profile   model.SecurityProfile
	deleteErr error
	saved     chan model.SecurityProfile
	deleted   chan string
}

func (r *deleteProfileRepo) GetByID(id string) (model.SecurityProfile, error) {
	if id != r.profile.ID {
		return model.SecurityProfile{}, errors.New("profile not found")
	}
	return r.profile, nil
}

func (r *deleteProfileRepo) Save(profile model.SecurityProfile) error {
	r.saved <- profile
	return nil
}

func (r *deleteProfileRepo) DeleteByID(id string) error {
	r.deleted <- id
	return r.deleteErr
}

type deleteF5Repo struct {
	f5.Repository
	fail error
	gate <-chan struct{}
}

func (r *deleteF5Repo) DeleteVS(ctx context.Context, _ string) error {
	if r.gate != nil {
		<-r.gate
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.fail
}

type auditEntry struct {
	level, action, metadata string
}

type recordingAuditRepo struct {
	entries chan auditEntry
}

func (r recordingAuditRepo) ErrorToLog(_ model.Auditlog, action, metadata string) error {
	r.entries <- auditEntry{"error", action, metadata}
	return nil
}

func (r recordingAuditRepo) InfoToLog(_ model.Auditlog, action, metadata string) error {
	r.entries <- auditEntry{"info", action, metadata}
	return nil
}

type deleteFixture struct {
	usecase *usecase
	repo    *deleteProfileRepo
	audit   recordingAuditRepo
	ctx     *gin.Context
	cancel  context.CancelFunc
}

func newDeleteFixture(f5Repo *deleteF5Repo, deleteErr error) deleteFixture {
	repo := &deleteProfileRepo{
		profile: model.SecurityProfile{
			ID: "sp-1", Name: "profile", ProjectID: "project",
			Status:                  model.SecurityProfileStatusActive,
			F5VirtualServerFullPath: "/Common/vs",
		},
		deleteErr: deleteErr,
		saved:     make(chan model.SecurityProfile, 10),
		deleted:   make(chan string, 1),
	}
	audit := recordingAuditRepo{entries: make(chan auditEntry, 10)}
	u := &usecase{repo: repo, f5Repo: f5Repo, projectRepo: certificateProjectRepo{},
		permissionUsecase: allowProjectPermission{}, auditlogRepo: audit}

	c, engine := gin.CreateTestContext(httptest.NewRecorder())
	engine.ContextWithFallback = true
	requestContext, cancel := context.WithCancel(context.Background())
	c.Request = httptest.NewRequest("DELETE", "/", nil).WithContext(requestContext)
	return deleteFixture{usecase: u, repo: repo, audit: audit, ctx: c, cancel: cancel}
}

// waitFinalAudit returns the audit entry written when the asynchronous delete
// finishes, skipping the "is being deleted" entry written by the caller.
func (f deleteFixture) waitFinalAudit(t *testing.T) auditEntry {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case e := <-f.audit.entries:
			if !strings.Contains(e.metadata, "is being deleted") {
				return e
			}
		case <-timeout:
			t.Fatal("asynchronous delete did not finish")
		}
	}
}

func lastSavedStatus(saved chan model.SecurityProfile) model.SecurityProfileStatus {
	var status model.SecurityProfileStatus
	for {
		select {
		case p := <-saved:
			status = p.Status
		default:
			return status
		}
	}
}

type deleteOutcomeCase struct {
	name        string
	f5Err       error
	dbErr       error
	wantLevel   string
	wantMessage string
	wantDeleted bool
	wantStatus  model.SecurityProfileStatus
}

func TestDeleteSecurityProfileOutcomes(t *testing.T) {
	cases := []deleteOutcomeCase{
		{
			name: "F5 delete fails", f5Err: errors.New("f5 down"),
			wantLevel: "error", wantMessage: "Failed to delete Security Profile resources",
			wantStatus: model.SecurityProfileStatusInactive,
		},
		{
			name: "database delete fails", dbErr: errors.New("db down"),
			wantLevel: "error", wantMessage: "Failed to delete Security Profile from database",
			wantDeleted: true, wantStatus: model.SecurityProfileStatusInactive,
		},
		{
			name:      "success",
			wantLevel: "info", wantMessage: "deleted successfully", wantDeleted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkDeleteOutcome(t, tc) })
	}
}

func checkDeleteOutcome(t *testing.T, tc deleteOutcomeCase) {
	f := newDeleteFixture(&deleteF5Repo{fail: tc.f5Err}, tc.dbErr)
	defer f.cancel()

	err := f.usecase.DeleteSecurityProfile(f.ctx, "sp-1")
	if err != nil {
		t.Fatal(err)
	}
	got := f.waitFinalAudit(t)
	if got.level != tc.wantLevel || !strings.Contains(got.metadata, tc.wantMessage) {
		t.Fatalf("final audit = %+v, want %s containing %q", got, tc.wantLevel, tc.wantMessage)
	}
	deleted := len(f.repo.deleted) == 1
	if deleted != tc.wantDeleted {
		t.Fatalf("DeleteByID called = %v, want %v", deleted, tc.wantDeleted)
	}
	// The first save marks the profile pending; on failure the last one marks it inactive.
	first := <-f.repo.saved
	if first.Status != model.SecurityProfileStatusPending {
		t.Fatalf("first saved status = %q, want pending", first.Status)
	}
	status := lastSavedStatus(f.repo.saved)
	if tc.wantStatus != "" && status != tc.wantStatus {
		t.Fatalf("last saved status = %q, want %q", status, tc.wantStatus)
	}
}

// The F5 delete runs after the handler has returned. It must not use the
// request context, which gin cancels (and reuses) once the request ends.
func TestDeleteSecurityProfileUsesDetachedContext(t *testing.T) {
	gate := make(chan struct{})
	f := newDeleteFixture(&deleteF5Repo{gate: gate}, nil)

	err := f.usecase.DeleteSecurityProfile(f.ctx, "sp-1")
	if err != nil {
		close(gate)
		t.Fatal(err)
	}
	f.cancel() // the request ends
	close(gate)

	got := f.waitFinalAudit(t)
	if got.level != "info" || !strings.Contains(got.metadata, "deleted successfully") {
		t.Fatalf("final audit = %+v, want successful delete after the request ended", got)
	}
}

// nodeShareRepo answers how many other profiles use the node.
type nodeShareRepo struct {
	Repository
	others int64
}

func (r nodeShareRepo) CountOtherByNodeFullPath(_, _ string) (int64, error) { return r.others, nil }
func (r nodeShareRepo) Save(model.SecurityProfile) error                    { return nil }

type nodeDeleteF5Repo struct {
	f5.Repository
	deleted []string
}

func (r *nodeDeleteF5Repo) DeleteNode(_ context.Context, path string) error {
	r.deleted = append(r.deleted, path)
	return nil
}

// Profiles with the same origin address share one F5 node, so the node is only
// deleted with the last profile that uses it.
func TestDeleteF5SecurityProfileKeepsSharedNode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		others      int64
		wantDeleted bool
	}{
		{"shared node is kept", 1, false},
		{"unused node is deleted", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f5Repo := &nodeDeleteF5Repo{}
			u := &usecase{repo: nodeShareRepo{others: tc.others}, f5Repo: f5Repo}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			profile := model.SecurityProfile{ID: "sp-1", F5NodeFullPath: "/Common/shared-node"}

			err := u.deleteF5SecurityProfile(c, &profile)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(f5Repo.deleted) == 1; got != tc.wantDeleted {
				t.Fatalf("DeleteNode calls = %v, want deleted %v", f5Repo.deleted, tc.wantDeleted)
			}
			if profile.F5NodeFullPath != "" {
				t.Fatalf("node path must be cleared from the profile, got %q", profile.F5NodeFullPath)
			}
		})
	}
}
