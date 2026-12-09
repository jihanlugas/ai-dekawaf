package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type saveResultProfileRepo struct {
	Repository
	err   error
	saved []model.SecurityProfile
}

func (r *saveResultProfileRepo) Save(profile model.SecurityProfile) error {
	r.saved = append(r.saved, profile)
	return r.err
}

// The old certificate resources may only be removed once the new ones are
// installed on F5 and saved to the database.
func TestFinishUpdateCertificateCleansUpOldResourcesOnlyAfterSave(t *testing.T) {
	oldPaths := []string{"/Common/old.crt", "/Common/old.key", "/Common/old-chain.crt"}
	cases := []struct {
		name        string
		failUpdate  bool
		saveErr     error
		wantCleanup bool
		wantLevel   string
		wantMessage string
	}{
		{"success", false, nil, true, "info", "certificate updated successfully"},
		{"database save fails", false, errors.New("db down"), false, "error", "save security profile"},
		{"F5 update fails", true, nil, false, "error", "patch failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := testFileHeaders(t, []byte("cert"), []byte("key"))
			req := request.UpdateSecurityProfileCertificate{CertificateFile: cert, KeyFile: key}
			f5Repo := &certificateF5Repo{failUpdate: tc.failUpdate}
			repo := &saveResultProfileRepo{err: tc.saveErr}
			audit := recordingAuditRepo{entries: make(chan auditEntry, 4)}
			u := &usecase{repo: repo, f5Repo: f5Repo, auditlogRepo: audit}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/", nil)
			old := model.SecurityProfile{ID: "id", Name: "test", F5ClientSSLFullPath: "/Common/test-ssl",
				F5CertificatePath: oldPaths[0], F5KeyPath: oldPaths[1], F5ChainPath: oldPaths[2]}

			u.finishUpdateSecurityProfileCertificate(c, old, req, model.Project{ID: "project"}, model.Auditlog{})

			for _, path := range oldPaths {
				if slices.Contains(f5Repo.deleted, path) != tc.wantCleanup {
					t.Fatalf("old resource %s deleted = %v, want %v (deleted %v)",
						path, !tc.wantCleanup, tc.wantCleanup, f5Repo.deleted)
				}
			}
			if len(repo.saved) != 1 {
				t.Fatalf("saved %d times, want 1", len(repo.saved))
			}
			assertAuditEntry(t, audit, tc.wantLevel, tc.wantMessage)
		})
	}
}

// enforcementF5Repo fakes the F5 calls of an enforcement mode update.
// GetApplyPolicyTask returns taskStatuses in order, repeating the last one.
type enforcementF5Repo struct {
	f5.Repository
	updateErr    error
	taskStatuses []string
	calls        []string
	polls        int
}

func (r *enforcementF5Repo) UpdatePolicyEnforcementMode(
	_ context.Context, policyID string, req request.F5UpdatePolicyEnforcementMode,
) (response.F5GetSecurityPolicy, error) {
	r.calls = append(r.calls, "UpdatePolicyEnforcementMode:"+policyID+":"+req.EnforcementMode)
	return response.F5GetSecurityPolicy{SelfLink: "https://localhost/mgmt/tm/asm/policies/" + policyID}, r.updateErr
}

func (r *enforcementF5Repo) ApplyPolicy(_ context.Context, req request.F5ApplyPolicy) (response.F5ApplyPolicy, error) {
	r.calls = append(r.calls, "ApplyPolicy:"+*req.PolicyReference.Link)
	return response.F5ApplyPolicy{ID: "task-1", Status: "NEW"}, nil
}

func (r *enforcementF5Repo) GetApplyPolicyTask(_ context.Context, taskID string) (response.F5ApplyPolicy, error) {
	status := r.taskStatuses[min(r.polls, len(r.taskStatuses)-1)]
	r.polls++
	task := response.F5ApplyPolicy{ID: taskID, Status: status}
	if status == applyPolicyFailure {
		task.Result.Message = "policy is locked"
	}
	return task, nil
}

func shortenApplyPolicyPolling(t *testing.T, timeout time.Duration) {
	t.Helper()
	oldInterval, oldTimeout := applyPolicyPollInterval, applyPolicyTimeout
	applyPolicyPollInterval, applyPolicyTimeout = time.Millisecond, timeout
	t.Cleanup(func() { applyPolicyPollInterval, applyPolicyTimeout = oldInterval, oldTimeout })
}

type finishUpdateCase struct {
	name         string
	newMode      string
	updateErr    error
	taskStatuses []string
	timeout      time.Duration
	wantCalls    []string
	wantMode     string
	wantLevel    string
	wantMessage  string
}

func TestFinishUpdateSecurityProfile(t *testing.T) {
	const apply = "ApplyPolicy:https://localhost/mgmt/tm/asm/policies/policy-id"
	cases := []finishUpdateCase{
		{
			name: "mode changed and applied", newMode: "blocking", taskStatuses: []string{"NEW", "STARTED", "COMPLETED"},
			wantCalls: []string{"UpdatePolicyEnforcementMode:policy-id:blocking", apply},
			wantMode:  "blocking", wantLevel: "info", wantMessage: "updated successfully",
		},
		{
			name: "apply fails and mode is rolled back", newMode: "blocking", taskStatuses: []string{"FAILURE"},
			wantCalls: []string{"UpdatePolicyEnforcementMode:policy-id:blocking", apply, "UpdatePolicyEnforcementMode:policy-id:transparent"},
			wantMode:  "transparent", wantLevel: "error", wantMessage: "policy is locked",
		},
		{
			name: "apply times out and mode is rolled back", newMode: "blocking", taskStatuses: []string{"STARTED"}, timeout: 5 * time.Millisecond,
			wantCalls: []string{"UpdatePolicyEnforcementMode:policy-id:blocking", apply, "UpdatePolicyEnforcementMode:policy-id:transparent"},
			wantMode:  "transparent", wantLevel: "error", wantMessage: "did not finish",
		},
		{
			name: "enforcement mode PATCH fails", newMode: "blocking", updateErr: errors.New("patch rejected"),
			wantCalls: []string{"UpdatePolicyEnforcementMode:policy-id:blocking"},
			wantMode:  "transparent", wantLevel: "error", wantMessage: "patch rejected",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runFinishUpdateCase(t, tc) })
	}
}

func runFinishUpdateCase(t *testing.T, tc finishUpdateCase) {
	t.Helper()
	timeout := tc.timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	shortenApplyPolicyPolling(t, timeout)
	f5Repo := &enforcementF5Repo{updateErr: tc.updateErr, taskStatuses: tc.taskStatuses}
	repo := &saveResultProfileRepo{}
	audit := recordingAuditRepo{entries: make(chan auditEntry, 4)}
	u := &usecase{repo: repo, f5Repo: f5Repo, auditlogRepo: audit}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	profile := model.SecurityProfile{ID: "id", Name: "profile", EnforcementMode: "transparent",
		F5PolicyID: "policy-id", Status: model.SecurityProfileStatusPending}

	u.finishUpdateSecurityProfile(c, profile, tc.newMode, model.SecurityProfileStatusActive, model.Project{ID: "project"}, model.Auditlog{})

	if !slices.Equal(f5Repo.calls, tc.wantCalls) {
		t.Fatalf("F5 calls = %v, want %v", f5Repo.calls, tc.wantCalls)
	}
	if len(repo.saved) != 1 {
		t.Fatalf("saved %d times, want 1", len(repo.saved))
	}
	saved := repo.saved[0]
	if saved.EnforcementMode != tc.wantMode || saved.Status != model.SecurityProfileStatusActive {
		t.Fatalf("saved mode=%s status=%s, want mode=%s status=active", saved.EnforcementMode, saved.Status, tc.wantMode)
	}
	assertAuditEntry(t, audit, tc.wantLevel, tc.wantMessage)
}

// assertAuditEntry waits for the next audit entry and checks its level and that
// its metadata contains wantMessage.
func assertAuditEntry(t *testing.T, audit recordingAuditRepo, wantLevel, wantMessage string) {
	t.Helper()
	select {
	case got := <-audit.entries:
		if got.level != wantLevel || !strings.Contains(got.metadata, wantMessage) {
			t.Fatalf("audit = %+v, want %s containing %q", got, wantLevel, wantMessage)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no audit entry")
	}
}

func newUpdateUsecase(profile model.SecurityProfile) (*usecase, *deleteProfileRepo) {
	repo := &deleteProfileRepo{profile: profile, saved: make(chan model.SecurityProfile, 10), deleted: make(chan string, 1)}
	return &usecase{repo: repo, f5Repo: &enforcementF5Repo{taskStatuses: []string{applyPolicyCompleted}},
		projectRepo: certificateProjectRepo{}, permissionUsecase: allowProjectPermission{},
		auditlogRepo: recordingAuditRepo{entries: make(chan auditEntry, 10)}}, repo
}

func TestUpdateSecurityProfileRejectsInvalidState(t *testing.T) {
	cases := []struct {
		name    string
		profile model.SecurityProfile
		want    string
	}{
		{"pending", model.SecurityProfile{ID: "sp-1", ProjectID: "project", EnforcementMode: "transparent",
			F5PolicyID: "policy-id", Status: model.SecurityProfileStatusPending}, constant.ErrSecurityProfilePending.Error()},
		{"no F5 policy", model.SecurityProfile{ID: "sp-1", ProjectID: "project", EnforcementMode: "transparent",
			Status: model.SecurityProfileStatusActive}, constant.ErrMissingF5Policy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, repo := newUpdateUsecase(tc.profile)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/", nil)
			_, err := u.UpdateSecurityProfile(c, "sp-1", request.UpdateSecurityProfile{
				Description: "new", EnforcementMode: "blocking",
			})
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(repo.saved) != 0 {
				t.Fatal("profile was saved")
			}
		})
	}
}

func TestUpdateSecurityProfileSavesPendingThenRestoresStatus(t *testing.T) {
	shortenApplyPolicyPolling(t, 5*time.Second)
	u, repo := newUpdateUsecase(model.SecurityProfile{ID: "sp-1", ProjectID: "project", Name: "profile",
		Description: "old", EnforcementMode: "transparent", F5PolicyID: "policy-id", Status: model.SecurityProfileStatusActive})
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)

	processing, err := u.UpdateSecurityProfile(c, "sp-1", request.UpdateSecurityProfile{
		Description: "new", EnforcementMode: "blocking",
	})
	if err != nil || !processing {
		t.Fatalf("processing = %v, err = %v, want true and no error", processing, err)
	}
	wants := []model.SecurityProfile{
		{Name: "profile", Description: "new", EnforcementMode: "transparent", Status: model.SecurityProfileStatusPending},
		{Name: "profile", Description: "new", EnforcementMode: "blocking", Status: model.SecurityProfileStatusActive},
	}
	for i, want := range wants {
		select {
		case got := <-repo.saved:
			if got.Name != want.Name || got.Description != want.Description ||
				got.EnforcementMode != want.EnforcementMode || got.Status != want.Status {
				t.Fatalf("save %d = %+v, want %+v", i, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("save %d did not happen", i)
		}
	}
}

// Without an enforcement mode change nothing goes to F5, so the update finishes
// before returning: one save, no pending status and no F5 call.
func TestUpdateSecurityProfileWithoutModeChangeIsSynchronous(t *testing.T) {
	for _, status := range []model.SecurityProfileStatus{model.SecurityProfileStatusActive, model.SecurityProfileStatusInactive} {
		t.Run(string(status), func(t *testing.T) {
			u, repo := newUpdateUsecase(model.SecurityProfile{ID: "sp-1", ProjectID: "project", Name: "profile",
				Description: "old", EnforcementMode: "transparent", Status: status})
			f5Repo := u.f5Repo.(*enforcementF5Repo)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/", nil)

			processing, err := u.UpdateSecurityProfile(c, "sp-1", request.UpdateSecurityProfile{
				Description: "new", EnforcementMode: "transparent",
			})
			if err != nil || processing {
				t.Fatalf("processing = %v, err = %v, want false and no error", processing, err)
			}
			if len(repo.saved) != 1 {
				t.Fatalf("saved %d times, want 1", len(repo.saved))
			}
			got := <-repo.saved
			if got.Description != "new" || got.EnforcementMode != "transparent" || got.Status != status {
				t.Fatalf("saved %+v, want description new, mode transparent, status %s", got, status)
			}
			if len(f5Repo.calls) != 0 {
				t.Fatalf("F5 calls = %v, want none", f5Repo.calls)
			}
		})
	}
}

// The certificate update must refuse a pending profile too: it saves the whole
// profile when it finishes, so running it next to another update would overwrite
// that update's result.
func TestUpdateSecurityProfileCertificateRejectsPendingProfile(t *testing.T) {
	u, repo := newUpdateUsecase(model.SecurityProfile{ID: "sp-1", ProjectID: "project",
		F5ClientSSLFullPath: "/Common/profile-client-ssl", Status: model.SecurityProfileStatusPending})
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)

	err := u.UpdateSecurityProfileCertificate(c, "sp-1", request.UpdateSecurityProfileCertificate{})
	if !errors.Is(err, constant.ErrSecurityProfilePending) {
		t.Fatalf("err = %v, want %v", err, constant.ErrSecurityProfilePending)
	}
	if len(repo.saved) != 0 {
		t.Fatal("profile was saved")
	}
}
