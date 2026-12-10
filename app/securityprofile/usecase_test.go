package securityprofile

import (
	"ai-dekawaf/app/f5"
	"ai-dekawaf/app/permission"
	"ai-dekawaf/app/project"
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"ai-dekawaf/response"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime/multipart"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type allowProjectPermission struct {
	permission.Usecase
}

func (allowProjectPermission) CheckUserPermission(_ *gin.Context, _, _ string, _ bool) bool {
	return true
}

type validationProjectRepo struct {
	project.Repository
	getErr error
	called bool
}

func (r *validationProjectRepo) ProjectAvailabilityStatus(_ string) (bool, error) {
	return true, nil
}

func (r *validationProjectRepo) GetByID(_ string, _ ...string) (model.Project, error) {
	r.called = true
	return model.Project{}, r.getErr
}

func makeTestCertificate(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func testFileHeaders(t *testing.T, cert, key []byte) (*multipart.FileHeader, *multipart.FileHeader) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, contents := range map[string][]byte{"cert": cert, "key": key} {
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader := multipart.NewReader(&body, writer.Boundary())
	form, err := reader.ReadForm(32 << 20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = form.RemoveAll() })
	return form.File["cert"][0], form.File["key"][0]
}

// multipartForm writes files into a multipart body and parses it back, so tests
// get real *multipart.FileHeader values whose backing storage can be removed.
func multipartForm(t *testing.T, files map[string][]byte) *multipart.Form {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, content := range files {
		// .pem is accepted for the certificate, key and chain alike.
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	form, err := multipart.NewReader(&body, writer.Boundary()).ReadForm(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = form.RemoveAll() })
	return form
}

func awaitSavedProfile(t *testing.T, saved <-chan model.SecurityProfile) model.SecurityProfile {
	t.Helper()
	select {
	case profile := <-saved:
		return profile
	case <-time.After(5 * time.Second):
		t.Fatal("asynchronous operation did not finish")
		return model.SecurityProfile{}
	}
}

func assertCertificateReopenable(t *testing.T, header *multipart.FileHeader, want []byte) {
	t.Helper()
	file, err := header.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, want) {
		t.Fatalf("certificate content changed: got %d bytes, want %d", len(content), len(want))
	}
}

type certificateValidationCase struct {
	name        string
	cert, key   []byte
	missingCert bool
	valid       bool
}

// runCertificateValidationCase asserts that an invalid certificate pair is
// rejected before the project is ever read, and that a valid one gets through.
func runCertificateValidationCase(t *testing.T, tc certificateValidationCase) {
	t.Helper()
	certHeader, keyHeader := testFileHeaders(t, tc.cert, tc.key)
	if tc.missingCert {
		certHeader = nil
	}
	stop := errors.New("stop after validation")
	projectRepo := &validationProjectRepo{getErr: stop}
	u := &usecase{projectRepo: projectRepo, permissionUsecase: allowProjectPermission{}}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	err := u.CreateSecurityProfile(c, request.CreateSecurityProfile{
		ProjectID: "project", CertificateFile: certHeader, KeyFile: keyHeader,
	})
	if !tc.valid {
		if !errors.Is(err, constant.ErrInvalidCertificate) || projectRepo.called {
			t.Fatalf("invalid pair not rejected before creation: called=%v err=%v", projectRepo.called, err)
		}
		return
	}
	if !errors.Is(err, stop) || !projectRepo.called {
		t.Fatalf("valid pair did not proceed: called=%v err=%v", projectRepo.called, err)
	}
	assertCertificateReopenable(t, certHeader, tc.cert)
}

func TestCreateSecurityProfileCertificateValidation(t *testing.T) {
	now := time.Now()
	cert, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherKey := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert, expiredKey := makeTestCertificate(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	futureCert, futureKey := makeTestCertificate(t, now.Add(time.Hour), now.Add(2*time.Hour))
	tests := []certificateValidationCase{
		{name: "matching pair", cert: cert, key: key, valid: true},
		{name: "malformed certificate", cert: []byte("invalid"), key: key},
		{name: "malformed key", cert: cert, key: []byte("invalid")},
		{name: "mismatched key", cert: cert, key: otherKey},
		{name: "expired certificate", cert: expiredCert, key: expiredKey},
		{name: "not yet valid certificate", cert: futureCert, key: futureKey},
		{name: "missing certificate", cert: cert, key: key, missingCert: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { runCertificateValidationCase(t, tt) })
	}
}

func TestCreateSecurityProfileUnreadableCertificate(t *testing.T) {
	projectRepo := &validationProjectRepo{}
	u := &usecase{projectRepo: projectRepo, permissionUsecase: allowProjectPermission{}}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	err := u.CreateSecurityProfile(c, request.CreateSecurityProfile{
		ProjectID: "project", CertificateFile: &multipart.FileHeader{}, KeyFile: &multipart.FileHeader{},
	})
	if err == nil || errors.Is(err, constant.ErrInvalidCertificate) || projectRepo.called {
		t.Fatalf("expected file read error before creation: called=%v err=%v", projectRepo.called, err)
	}
}

func TestDeleteF5Resource(t *testing.T) {
	called := false
	if err := deleteF5Resource("x", "", func() error { called = true; return nil }); err != nil || called {
		t.Fatalf("empty path must be skipped: called=%v err=%v", called, err)
	}
	if err := deleteF5Resource("x", "/Common/a", func() error { return fmt.Errorf("wrap: %w", f5.ErrNotFound) }); err != nil {
		t.Fatalf("not found must be treated as deleted: %v", err)
	}
	boom := errors.New("boom")
	if err := deleteF5Resource("x", "/Common/a", func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
}

type createCertificateProfileRepo struct {
	certificateProfileRepo
}

func (r *createCertificateProfileRepo) Create(profile model.SecurityProfile) error {
	r.profile = profile
	return nil
}

type createCertificateF5Repo struct {
	certificateF5Repo
	uploaded map[string][]byte
	reached  chan struct{}
}

func (r *createCertificateF5Repo) CreateNode(_ context.Context, _ request.F5CreateNode) (response.F5CreateNode, error) {
	return response.F5CreateNode{FullPath: "/Common/node"}, nil
}

func (r *createCertificateF5Repo) ListNode(_ context.Context) (response.F5ListNode, error) {
	return response.F5ListNode{}, nil
}

func (r *createCertificateF5Repo) CreatePool(_ context.Context, _ request.F5CreatePool) (response.F5CreatePool, error) {
	return response.F5CreatePool{FullPath: "/Common/pool"}, nil
}

func (r *createCertificateF5Repo) Upload(ctx context.Context, name string, file *multipart.FileHeader) (response.F5Upload, error) {
	res, err := r.certificateF5Repo.Upload(ctx, name, file)
	if err != nil {
		return res, err
	}
	f, err := file.Open()
	if err != nil {
		return res, err
	}
	defer f.Close()
	content, err := io.ReadAll(f)
	if err != nil {
		return res, err
	}
	r.uploaded[name] = content
	return res, nil
}

func (r *createCertificateF5Repo) CreateSslSecurityProfile(_ context.Context, _ request.F5CreateSslSecurityProfile) (response.F5CreateSslSecurityProfile, error) {
	close(r.reached)
	return response.F5CreateSslSecurityProfile{}, errors.New("stop after file uploads")
}

func TestCreateSecurityProfileCopyFailureDoesNotCreateProfile(t *testing.T) {
	now := time.Now()
	cert, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	certHeader, keyHeader := testFileHeaders(t, cert, key)
	repo := &createCertificateProfileRepo{certificateProfileRepo{saved: make(chan model.SecurityProfile, 1)}}
	u := &usecase{repo: repo, projectRepo: certificateProjectRepo{}, permissionUsecase: allowProjectPermission{}}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	err := u.CreateSecurityProfile(c, request.CreateSecurityProfile{
		ProjectID: "project", CertificateFile: certHeader, KeyFile: keyHeader, ChainFile: &multipart.FileHeader{},
	})
	if err == nil || repo.profile.ID != "" {
		t.Fatalf("expected file copy failure before creating profile: profile=%+v err=%v", repo.profile, err)
	}
}

// expectedUpload is one file the usecase must upload to F5. Upload names are
// "<slug>-<8 hex>" plus ".crt", "-chain.crt" or ".key", and all files of one
// profile share the same "<slug>-<8 hex>" base, captured by the pattern group.
type expectedUpload struct {
	pattern *regexp.Regexp
	content []byte
}

func matchF5UploadName(t *testing.T, uploaded map[string][]byte, pattern *regexp.Regexp) string {
	t.Helper()
	var matched []string
	for name := range uploaded {
		if pattern.MatchString(name) {
			matched = append(matched, name)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("want exactly one upload matching %s, got %v", pattern, matched)
	}
	return matched[0]
}

func assertF5Uploads(t *testing.T, uploaded map[string][]byte, expected []expectedUpload) {
	t.Helper()
	if len(uploaded) != len(expected) {
		t.Fatalf("uploaded %d files, want %d", len(uploaded), len(expected))
	}
	bases := make(map[string]bool)
	for _, want := range expected {
		name := matchF5UploadName(t, uploaded, want.pattern)
		if !bytes.Equal(uploaded[name], want.content) {
			t.Fatalf("uploaded file %s has unexpected contents", name)
		}
		bases[want.pattern.FindStringSubmatch(name)[1]] = true
	}
	if len(bases) != 1 {
		t.Fatalf("uploaded files do not share one name base: %v", bases)
	}
}

func TestCreateSecurityProfileAsyncUploadedFiles(t *testing.T) {
	for _, withChain := range []bool{false, true} {
		t.Run(fmt.Sprintf("chain=%v", withChain), func(t *testing.T) {
			now := time.Now()
			cert, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
			expected := []expectedUpload{
				{regexp.MustCompile(`^(profile-[0-9a-f]{8})\.crt$`), cert},
				{regexp.MustCompile(`^(profile-[0-9a-f]{8})\.key$`), key},
			}
			files := map[string][]byte{"certificateFile": cert, "keyFile": key}
			if withChain {
				// The chain is validated, so it has to be a real certificate.
				files["chainFile"], _ = makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
				expected = append(expected, expectedUpload{regexp.MustCompile(`^(profile-[0-9a-f]{8})-chain\.crt$`), files["chainFile"]})
			}
			form := multipartForm(t, files)
			req := request.CreateSecurityProfile{
				ProjectID: "project", Name: "profile", CertificateFile: form.File["certificateFile"][0], KeyFile: form.File["keyFile"][0],
			}
			if withChain {
				req.ChainFile = form.File["chainFile"][0]
			}
			gate := make(chan struct{})
			f5Repo := &createCertificateF5Repo{
				certificateF5Repo: certificateF5Repo{gate: gate},
				uploaded:          make(map[string][]byte),
				reached:           make(chan struct{}),
			}
			profileRepo := &createCertificateProfileRepo{certificateProfileRepo{saved: make(chan model.SecurityProfile, 1)}}
			u := &usecase{repo: profileRepo, f5Repo: f5Repo, projectRepo: certificateProjectRepo{},
				permissionUsecase: allowProjectPermission{}, auditlogRepo: certificateAuditRepo{}}
			c, engine := gin.CreateTestContext(httptest.NewRecorder())
			engine.ContextWithFallback = true
			requestContext, cancel := context.WithCancel(context.Background())
			c.Request = httptest.NewRequest("POST", "/", nil).WithContext(requestContext)
			if err := u.CreateSecurityProfile(c, req); err != nil {
				cancel()
				close(gate)
				t.Fatal(err)
			}
			cancel()
			if err := form.RemoveAll(); err != nil {
				close(gate)
				t.Fatal(err)
			}
			close(gate)
			awaitSavedProfile(t, profileRepo.saved)
			select {
			case <-f5Repo.reached:
			default:
				t.Fatal("create did not reach client SSL after request cleanup")
			}
			assertF5Uploads(t, f5Repo.uploaded, expected)
		})
	}
}

type certificateProfileRepo struct {
	Repository
	profile model.SecurityProfile
	saved   chan model.SecurityProfile
}

func (r *certificateProfileRepo) GetByID(id string) (model.SecurityProfile, error) {
	if id != r.profile.ID {
		return model.SecurityProfile{}, errors.New("profile not found")
	}
	return r.profile, nil
}

func (r *certificateProfileRepo) Save(profile model.SecurityProfile) error {
	r.saved <- profile
	return nil
}

type certificateProjectRepo struct{ project.Repository }

func (certificateProjectRepo) ProjectAvailabilityStatus(_ string) (bool, error) {
	return true, nil
}

func (certificateProjectRepo) GetByID(_ string, _ ...string) (model.Project, error) {
	return model.Project{ID: "project"}, nil
}

type certificateAuditRepo struct{}

func (certificateAuditRepo) ErrorToLog(model.Auditlog, string, string) error { return nil }
func (certificateAuditRepo) InfoToLog(model.Auditlog, string, string) error  { return nil }

type denyProjectPermission struct{ permission.Usecase }

func (denyProjectPermission) CheckUserPermission(_ *gin.Context, _, _ string, _ bool) bool {
	return false
}

func TestUpdateCertificateRejectsInvalidOrUnauthorized(t *testing.T) {
	now := time.Now()
	cert, _ := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	_, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	certHeader, keyHeader := testFileHeaders(t, cert, key)
	req := request.UpdateSecurityProfileCertificate{CertificateFile: certHeader, KeyFile: keyHeader}
	for _, tt := range []struct {
		name        string
		permission  permission.Usecase
		wantInvalid bool
	}{
		{"invalid pair", allowProjectPermission{}, true},
		{"unauthorized", denyProjectPermission{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := &certificateProfileRepo{profile: model.SecurityProfile{
				ID: "id", ProjectID: "project", F5ClientSSLFullPath: "/Common/profile",
			}, saved: make(chan model.SecurityProfile, 1)}
			u := &usecase{repo: repo, projectRepo: certificateProjectRepo{}, permissionUsecase: tt.permission}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", "/", nil)
			err := u.UpdateSecurityProfileCertificate(c, "id", req)
			if err == nil || errors.Is(err, constant.ErrInvalidCertificate) != tt.wantInvalid {
				t.Fatalf("unexpected error: %v", err)
			}
			select {
			case saved := <-repo.saved:
				t.Fatalf("invalid request saved profile: %+v", saved)
			default:
			}
		})
	}
}

func assertUpdatedCertificate(t *testing.T, result model.SecurityProfile, wantStatus model.SecurityProfileStatus, failUpdate bool) {
	t.Helper()
	if result.Status != wantStatus {
		t.Fatalf("status=%s, want %s", result.Status, wantStatus)
	}
	if failUpdate {
		return
	}
	if result.F5CertificatePath == "" || result.F5KeyPath == "" || result.F5ChainPath != "" {
		t.Fatalf("unexpected updated paths: %+v", result)
	}
}

func TestUpdateSecurityProfileCertificateAsync(t *testing.T) {
	for _, tt := range []struct {
		name       string
		failUpdate bool
		wantStatus model.SecurityProfileStatus
	}{
		{"success", false, model.SecurityProfileStatusActive},
		{"F5 failure", true, model.SecurityProfileStatusInactive},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()
			cert, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
			form := multipartForm(t, map[string][]byte{"certificateFile": cert, "keyFile": key})
			profile := model.SecurityProfile{ID: "id", ProjectID: "project", Name: "profile", F5ClientSSLFullPath: "/Common/profile"}
			profileRepo := &certificateProfileRepo{profile: profile, saved: make(chan model.SecurityProfile, 2)}
			gate := make(chan struct{})
			f5Repo := &certificateF5Repo{gate: gate, failUpdate: tt.failUpdate}
			u := &usecase{repo: profileRepo, f5Repo: f5Repo, projectRepo: certificateProjectRepo{},
				permissionUsecase: allowProjectPermission{}, auditlogRepo: certificateAuditRepo{}}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			requestContext, cancel := context.WithCancel(context.Background())
			c.Request = httptest.NewRequest("POST", "/", nil).WithContext(requestContext)
			if err := u.UpdateSecurityProfileCertificate(c, "id", request.UpdateSecurityProfileCertificate{
				CertificateFile: form.File["certificateFile"][0], KeyFile: form.File["keyFile"][0],
			}); err != nil {
				cancel()
				t.Fatal(err)
			}
			if pending := <-profileRepo.saved; pending.Status != model.SecurityProfileStatusPending {
				t.Fatalf("expected pending status: %+v", pending)
			}
			cancel()
			if err := form.RemoveAll(); err != nil {
				t.Fatal(err)
			}
			close(gate)
			assertUpdatedCertificate(t, awaitSavedProfile(t, profileRepo.saved), tt.wantStatus, tt.failUpdate)
		})
	}
}

type certificateF5Repo struct {
	f5.Repository
	update      request.F5UpdateSslSecurityProfile
	updatePath  string
	failInstall bool
	failUpdate  bool
	deleted     []string
	gate        <-chan struct{}
}

func (r *certificateF5Repo) Upload(ctx context.Context, name string, file *multipart.FileHeader) (response.F5Upload, error) {
	if r.gate != nil {
		<-r.gate
		r.gate = nil
	}
	if err := ctx.Err(); err != nil {
		return response.F5Upload{}, err
	}
	f, err := file.Open()
	if err != nil {
		return response.F5Upload{}, err
	}
	defer f.Close()
	if _, err := io.ReadAll(f); err != nil {
		return response.F5Upload{}, err
	}
	return response.F5Upload{LocalFilePath: "/tmp/" + name}, nil
}

func (r *certificateF5Repo) InstallCertOrChain(_ context.Context, _ request.F5Install) (response.F5Install, error) {
	return response.F5Install{}, nil
}

func (r *certificateF5Repo) InstallKey(_ context.Context, _ request.F5Install) (response.F5Install, error) {
	if r.failInstall {
		return response.F5Install{}, errors.New("install key failed")
	}
	return response.F5Install{}, nil
}

func (r *certificateF5Repo) UpdateSslSecurityProfile(_ context.Context, path string, req request.F5UpdateSslSecurityProfile) (response.F5CreateSslSecurityProfile, error) {
	r.updatePath, r.update = path, req
	if r.failUpdate {
		return response.F5CreateSslSecurityProfile{}, errors.New("patch failed")
	}
	return response.F5CreateSslSecurityProfile{}, nil
}

func (r *certificateF5Repo) DeleteCertOrChain(_ context.Context, path string) error {
	r.deleted = append(r.deleted, path)
	return nil
}

func (r *certificateF5Repo) DeleteKey(ctx context.Context, path string) error {
	return r.DeleteCertOrChain(ctx, path)
}

// runUpdateF5Certificate calls updateF5Certificate against repo and returns the
// updated profile, the profile it started from, and the error.
func runUpdateF5Certificate(t *testing.T, repo *certificateF5Repo, chain bool) (updated, old model.SecurityProfile, err error) {
	t.Helper()
	cert, key := testFileHeaders(t, []byte("cert"), []byte("key"))
	req := request.UpdateSecurityProfileCertificate{CertificateFile: cert, KeyFile: key}
	if chain {
		req.ChainFile = cert
	}
	u := &usecase{f5Repo: repo}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil)
	old = model.SecurityProfile{Name: "test", F5ClientSSLFullPath: "/Common/test-ssl",
		F5CertificatePath: "/Common/old.crt", F5KeyPath: "/Common/old.key", F5ChainPath: "/Common/old-chain.crt"}
	updated, err = u.updateF5Certificate(c, old, req)
	return updated, old, err
}

func assertF5ChainPath(t *testing.T, updated model.SecurityProfile, entry request.F5CertKeyChain, chain bool) {
	t.Helper()
	if chain {
		if updated.F5ChainPath != f5CommonPath(entry.Chain) {
			t.Fatalf("chain not updated: profile=%+v entry=%+v", updated, entry)
		}
		return
	}
	if entry.Chain != "" || updated.F5ChainPath != "" {
		t.Fatalf("old chain not cleared: profile=%+v entry=%+v", updated, entry)
	}
}

func TestUpdateF5Certificate(t *testing.T) {
	for _, chain := range []bool{false, true} {
		t.Run(fmt.Sprintf("chain=%v", chain), func(t *testing.T) {
			repo := &certificateF5Repo{}
			updated, old, err := runUpdateF5Certificate(t, repo, chain)
			if err != nil || repo.updatePath != old.F5ClientSSLFullPath || len(repo.update.CertKeyChain) != 1 {
				t.Fatalf("update: profile=%+v request=%+v err=%v", updated, repo.update, err)
			}
			entry := repo.update.CertKeyChain[0]
			if updated.F5CertificatePath != f5CommonPath(entry.Cert) || updated.F5KeyPath != f5CommonPath(entry.Key) ||
				updated.F5CertificatePath == old.F5CertificatePath {
				t.Fatalf("incorrect paths: profile=%+v entry=%+v", updated, entry)
			}
			assertF5ChainPath(t, updated, entry, chain)
		})
	}
}

func TestUpdateF5CertificateFailures(t *testing.T) {
	for _, tt := range []struct {
		name        string
		failInstall bool
		failUpdate  bool
	}{
		{name: "install failure cleans new certificate", failInstall: true},
		{name: "patch failure retains resources", failUpdate: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := &certificateF5Repo{failInstall: tt.failInstall, failUpdate: tt.failUpdate}
			updated, old, err := runUpdateF5Certificate(t, repo, false)
			if err == nil || updated.F5CertificatePath != old.F5CertificatePath {
				t.Fatalf("failure: profile=%+v err=%v", updated, err)
			}
			if tt.failInstall && (len(repo.deleted) != 1 || !strings.HasSuffix(repo.deleted[0], ".crt")) {
				t.Fatalf("installed certificate was not cleaned: %v", repo.deleted)
			}
			if tt.failUpdate && (len(repo.deleted) != 0 || !strings.Contains(err.Error(), "resources retained")) {
				t.Fatalf("ambiguous patch must retain resources: deleted=%v err=%v", repo.deleted, err)
			}
		})
	}
}

func TestCopyCertificateFilesSurvivesMultipartCleanup(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, name := range []string{"certificateFile", "keyFile", "chainFile"} {
		part, err := writer.CreateFormFile(name, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	form, err := multipart.NewReader(&body, writer.Boundary()).ReadForm(0)
	if err != nil {
		t.Fatal(err)
	}
	req, err := copyCertificateFiles(request.UpdateSecurityProfileCertificate{
		CertificateFile: form.File["certificateFile"][0], KeyFile: form.File["keyFile"][0], ChainFile: form.File["chainFile"][0],
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := form.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	for name, header := range map[string]*multipart.FileHeader{"certificateFile": req.CertificateFile, "keyFile": req.KeyFile, "chainFile": req.ChainFile} {
		file, err := header.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(file)
		file.Close()
		if err != nil || string(content) != name {
			t.Fatalf("%s content=%q err=%v", name, content, err)
		}
	}
}
