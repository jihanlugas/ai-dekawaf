package securityprofile

import (
	"ai-dekawaf/model"
	"ai-dekawaf/request"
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
			select {
			case got := <-audit.entries:
				if got.level != tc.wantLevel || !strings.Contains(got.metadata, tc.wantMessage) {
					t.Fatalf("audit = %+v, want %s containing %q", got, tc.wantLevel, tc.wantMessage)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no audit entry")
			}
		})
	}
}
