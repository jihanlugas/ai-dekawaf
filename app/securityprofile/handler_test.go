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
		`{"projectId":"project","name":"profile","domain":"example.com","node":"node","pool":"pool","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`))
	c.Request.Header.Set("Content-Type", "application/json")
	(&Handler{Usecase: u}).Create(c)
	if recorder.Code != http.StatusBadRequest || !u.called {
		t.Fatalf("status = %d, usecase called = %v, response = %s", recorder.Code, u.called, recorder.Body.String())
	}
}

func TestCreateMultipart(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	fields := map[string][]string{
		"projectId": {"project"}, "name": {"profile"}, "description": {"description"}, "domain": {"example.com"},
		"node": {"node"}, "pool": {"pool"}, "port": {"443"}, "destination": {"192.0.2.1"},
		"serverTechnologies": {"Flask", "Python"}, "enforcementMode": {"blocking"},
		"botProtection": {"true"},
	}
	for name, values := range fields {
		for _, value := range values {
			if err := writer.WriteField(name, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	files := map[string]string{"certificateFile": "certificate", "keyFile": "key", "chainFile": "chain"}
	for name, contents := range files {
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, contents); err != nil {
			t.Fatal(err)
		}
	}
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
	if got.ProjectID != "project" || got.Name != "profile" || got.Description != "description" || got.Domain != "example.com" ||
		got.Node != "node" || got.Pool != "pool" || got.Port != "443" || got.Destination != "192.0.2.1" ||
		!reflect.DeepEqual(got.ServerTecnologies, []string{"Flask", "Python"}) ||
		got.EnforcementMode != "blocking" || !got.BotProtection {
		t.Fatalf("unexpected request: %+v", got)
	}
	for name, header := range map[string]*multipart.FileHeader{
		"certificateFile": got.CertificateFile, "keyFile": got.KeyFile, "chainFile": got.ChainFile,
	} {
		if header == nil || header.Filename != name+".pem" {
			t.Fatalf("%s: unexpected file header: %+v", name, header)
		}
		file, err := header.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(file)
		file.Close()
		if err != nil || string(content) != files[name] {
			t.Fatalf("%s: content = %q, error = %v", name, content, err)
		}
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
		{"json remains supported", "application/json", `{"projectId":"project","name":"profile","domain":"example.com","node":"node","pool":"pool","port":"443","destination":"192.0.2.1","enforcementMode":"blocking","certificateFile":{"Filename":"cert.pem"},"keyFile":{"Filename":"key.pem"}}`, http.StatusOK, true},
		{"invalid form value", "application/x-www-form-urlencoded", "botProtection=invalid", http.StatusBadRequest, false},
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
	} {
		t.Run(tt.name, func(t *testing.T) {
			var body bytes.Buffer
			writer := multipart.NewWriter(&body)
			for _, name := range []string{"certificateFile", "keyFile"} {
				if name == "keyFile" && !tt.includeKey {
					continue
				}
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
			u := &captureCertificateUpdate{err: tt.err}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Params = gin.Params{{Key: "id", Value: "profile-id"}}
			c.Request = httptest.NewRequest(http.MethodPost, "/security-profile/profile-id/certificate", &body)
			c.Request.Header.Set("Content-Type", writer.FormDataContentType())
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
