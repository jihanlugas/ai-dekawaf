package securityprofile

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/model"
	"ai-dekawaf/request"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type captureUsecase struct {
	Usecase
	called bool
	req    request.CreateSecurityProfile
	err    error
}

func (u *captureUsecase) CreateSecurityProfile(_ *gin.Context, req request.CreateSecurityProfile) error {
	u.called = true
	u.req = req
	return u.err
}

func TestCreateCertificateValidationError(t *testing.T) {
	u := &captureUsecase{err: fmt.Errorf("%w: bad key", constant.ErrInvalidCertificate)}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/security-profile", strings.NewReader(
		`{"projectId":"project","name":"profile","domain":"example.com","node":"192.0.2.2","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&Handler{Usecase: u}).Create(c)
	if recorder.Code != http.StatusBadRequest || !u.called {
		t.Fatalf("status = %d, usecase called = %v, response = %s", recorder.Code, u.called, recorder.Body.String())
	}
	// The reason must reach the user, not only a generic "Invalid request".
	if want := `"message":"invalid certificate or private key: bad key"`; !strings.Contains(recorder.Body.String(), want) {
		t.Fatalf("response = %s, want it to contain %s", recorder.Body.String(), want)
	}
}

func writeMultipartFields(t *testing.T, writer *multipart.Writer, fields map[string][]string) {
	t.Helper()
	for name, values := range fields {
		for _, value := range values {
			if err := writer.WriteField(name, value); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func writeMultipartFiles(t *testing.T, writer *multipart.Writer, files map[string]string) {
	t.Helper()
	for name, contents := range files {
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, contents); err != nil {
			t.Fatal(err)
		}
	}
}

func assertCreateScalars(t *testing.T, got request.CreateSecurityProfile) {
	t.Helper()
	for _, field := range []struct{ name, got, want string }{
		{"projectId", got.ProjectID, "project"},
		{"name", got.Name, "profile"},
		{"description", got.Description, "description"},
		{"domain", got.Domain, "example.com"},
		{"node", got.Node, "192.0.2.2"},
		{"port", got.Port, "443"},
		{"destination", got.Destination, "192.0.2.1"},
		{"enforcementMode", got.EnforcementMode, "blocking"},
	} {
		if field.got != field.want {
			t.Errorf("%s = %q, want %q", field.name, field.got, field.want)
		}
	}
}

func assertUploadedFile(t *testing.T, name string, header *multipart.FileHeader, want string) {
	t.Helper()
	if header == nil {
		t.Fatalf("%s: missing file header", name)
	}
	if header.Filename != name+".pem" {
		t.Errorf("%s: filename = %q, want %q", name, header.Filename, name+".pem")
	}
	file, err := header.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != want {
		t.Errorf("%s: content = %q, want %q", name, content, want)
	}
}

func TestCreateMultipart(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	writeMultipartFields(t, writer, map[string][]string{
		"projectId": {"project"}, "name": {"profile"}, "description": {"description"}, "domain": {"example.com"},
		"node": {"192.0.2.2"}, "port": {"443"}, "destination": {"192.0.2.1"},
		"serverTechnologies": {"Flask", "Python"}, "enforcementMode": {"blocking"},
		"botProtection": {"true"},
	})
	files := map[string]string{"certificateFile": "certificate", "keyFile": "key", "chainFile": "chain"}
	writeMultipartFiles(t, writer, files)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	u := &captureUsecase{}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/security-profile", &body)
	c.Request.Header.Set("Content-Type", writer.FormDataContentType())
	(&Handler{Usecase: u}).Create(c)

	if recorder.Code != http.StatusOK || !u.called {
		t.Fatalf("status = %d, usecase called = %v, response = %s", recorder.Code, u.called, recorder.Body.String())
	}
	got := u.req
	assertCreateScalars(t, got)
	if !reflect.DeepEqual(got.ServerTecnologies, []string{"Flask", "Python"}) {
		t.Errorf("serverTechnologies = %v, want [Flask Python]", got.ServerTecnologies)
	}
	if !got.BotProtection {
		t.Error("botProtection = false, want true")
	}
	for name, header := range map[string]*multipart.FileHeader{
		"certificateFile": got.CertificateFile, "keyFile": got.KeyFile, "chainFile": got.ChainFile,
	} {
		assertUploadedFile(t, name, header, files[name])
	}
}

func TestCreateBinding(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		status      int
		called      bool
	}{
		{"json remains supported", "application/json", `{"projectId":"project","name":"profile","domain":"example.com","node":"192.0.2.2","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`, http.StatusOK, true},
		{"invalid form value", "application/x-www-form-urlencoded", "botProtection=invalid", http.StatusBadRequest, false},
		{"missing node", "application/json", `{"projectId":"project","name":"profile","domain":"example.com","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`, http.StatusBadRequest, false},
		{"invalid node", "application/json", `{"projectId":"project","name":"profile","domain":"example.com","node":"not-an-ip","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`, http.StatusBadRequest, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := &captureUsecase{}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequest(http.MethodPost, "/security-profile", strings.NewReader(tt.body))
			c.Request.Header.Set("Content-Type", tt.contentType)
			(&Handler{Usecase: u}).Create(c)
			if recorder.Code != tt.status || u.called != tt.called {
				t.Fatalf("status = %d, usecase called = %v, response = %s", recorder.Code, u.called, recorder.Body.String())
			}
			if tt.called && u.req.Name != "profile" {
				t.Fatalf("name = %q", u.req.Name)
			}
		})
	}
}

type captureCertificateUpdate struct {
	Usecase
	id     string
	req    request.UpdateSecurityProfileCertificate
	err    error
	called bool
}

func (u *captureCertificateUpdate) UpdateSecurityProfileCertificate(_ *gin.Context, id string, req request.UpdateSecurityProfileCertificate) error {
	u.called, u.id, u.req = true, id, req
	return u.err
}

func certificateUpdateBody(t *testing.T, includeKey bool) (*bytes.Buffer, string) {
	t.Helper()
	names := []string{"certificateFile"}
	if includeKey {
		names = append(names, "keyFile")
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, name := range names {
		part, err := writer.CreateFormFile(name, name+".pem")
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
	return &body, writer.FormDataContentType()
}

func TestUpdateCertificateMultipart(t *testing.T) {
	for _, tt := range []struct {
		name       string
		includeKey bool
		err        error
		wantStatus int
		wantCalled bool
	}{
		{"valid", true, nil, http.StatusOK, true},
		{"missing key", false, nil, http.StatusBadRequest, false},
		{"invalid certificate", true, constant.ErrInvalidCertificate, http.StatusBadRequest, true},
		{"profile pending", true, constant.ErrSecurityProfilePending, http.StatusConflict, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body, contentType := certificateUpdateBody(t, tt.includeKey)
			u := &captureCertificateUpdate{err: tt.err}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Params = gin.Params{{Key: "id", Value: "profile-id"}}
			c.Request = httptest.NewRequest(http.MethodPost, "/security-profile/profile-id/certificate", body)
			c.Request.Header.Set("Content-Type", contentType)
			(&Handler{Usecase: u}).UpdateCertificate(c)
			if recorder.Code != tt.wantStatus || u.called != tt.wantCalled {
				t.Fatalf("status=%d called=%v body=%s", recorder.Code, u.called, recorder.Body.String())
			}
			if u.called && (u.id != "profile-id" || u.req.CertificateFile == nil || u.req.KeyFile == nil) {
				t.Fatalf("id=%q request=%+v", u.id, u.req)
			}
		})
	}
}

type pageUsecase struct {
	Usecase
	err error
}

func (u pageUsecase) PageSecurityProfile(
	_ *gin.Context, _ request.PageSecurityProfile,
) ([]model.SecurityProfile, int64, error) {
	return nil, 0, u.err
}

func TestPageErrorStatus(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, http.StatusOK},
		{"invalid sort field", fmt.Errorf("%w: f5_key_path", constant.ErrInvalidSortField), http.StatusBadRequest},
		{"other failure", errors.New("db down"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodGet, "/security-profile?projectId=project&sortField=name", nil)
		handler := NewHandler(pageUsecase{err: tc.err})
		handler.Page(c)
		if recorder.Code != tc.want {
			t.Errorf("%s: status = %d, want %d (body %s)", tc.name, recorder.Code, tc.want, recorder.Body.String())
		}
	}
}

type updateUsecase struct {
	Usecase
	called     bool
	id         string
	req        request.UpdateSecurityProfile
	processing bool
	err        error
}

func (u *updateUsecase) UpdateSecurityProfile(_ *gin.Context, id string, req request.UpdateSecurityProfile) (bool, error) {
	u.called, u.id, u.req = true, id, req
	return u.processing, u.err
}

func TestUpdateHandler(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		processing  bool
		err         error
		wantStatus  int
		wantCalled  bool
		wantMessage string
	}{
		{"success", `{"description":" desc ","enforcementMode":" blocking "}`, false, nil, http.StatusOK, true, "Security profile updated"},
		{"processing on F5", `{"enforcementMode":"blocking"}`, true, nil, http.StatusOK, true, "being processed"},
		{"profile pending", `{"enforcementMode":"blocking"}`, false, constant.ErrSecurityProfilePending, http.StatusConflict, true, ""},
		{"usecase error", `{"enforcementMode":"blocking"}`, false, errors.New("db down"), http.StatusInternalServerError, true, ""},
		{"invalid enforcement mode", `{"enforcementMode":"learning"}`, false, nil, http.StatusBadRequest, false, ""},
		{"missing enforcement mode", `{"description":"desc"}`, false, nil, http.StatusBadRequest, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &updateUsecase{processing: tc.processing, err: tc.err}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Params = gin.Params{{Key: "id", Value: "sp-1"}}
			c.Request = httptest.NewRequest(http.MethodPost, "/security-profile/sp-1/update", strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			(&Handler{Usecase: u}).Update(c)
			if recorder.Code != tc.wantStatus || u.called != tc.wantCalled {
				t.Fatalf("status = %d, called = %v, response = %s", recorder.Code, u.called, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), tc.wantMessage) {
				t.Fatalf("response = %s, want message containing %q", recorder.Body.String(), tc.wantMessage)
			}
			if tc.name == "success" && (u.id != "sp-1" || u.req.Description != "desc" || u.req.EnforcementMode != "blocking") {
				t.Fatalf("id = %s, req = %+v", u.id, u.req)
			}
		})
	}
}
