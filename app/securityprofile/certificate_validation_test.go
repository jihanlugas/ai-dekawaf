package securityprofile

import (
	"ai-dekawaf/constant"
	"bytes"
	"encoding/pem"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// uploadedFile is one file of a certificate upload: its name decides the
// extension check and its content the PEM checks.
type uploadedFile struct {
	name    string
	content []byte
}

// fileHeaders turns the files into real *multipart.FileHeader values. A nil
// entry stays nil, like an omitted optional chain.
func fileHeaders(t *testing.T, files ...*uploadedFile) []*multipart.FileHeader {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for i, file := range files {
		if file == nil {
			continue
		}
		part, err := writer.CreateFormFile(string(rune('a'+i)), file.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(file.content); err != nil {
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
	headers := make([]*multipart.FileHeader, len(files))
	for i, file := range files {
		if file != nil {
			headers[i] = form.File[string(rune('a'+i))][0]
		}
	}
	return headers
}

func TestValidateCertificateFiles(t *testing.T) {
	now := time.Now()
	cert, key := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	intermediate, _ := makeTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredIntermediate, _ := makeTestCertificate(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	oversized := append(append([]byte{}, cert...), bytes.Repeat([]byte("\n"), constant.MaxCertificateFileSize)...)
	brokenBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})

	tests := []struct {
		name             string
		cert, key, chain *uploadedFile
		wantErr          string // empty: the files are valid
	}{
		{name: "valid without chain", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key}},
		{name: "valid with chain", cert: &uploadedFile{"site.pem", cert}, key: &uploadedFile{"site.pem", key},
			chain: &uploadedFile{"chain.cer", append(append([]byte{}, intermediate...), intermediate...)}},
		{name: "extension is case-insensitive", cert: &uploadedFile{"SITE.CRT", cert}, key: &uploadedFile{"SITE.KEY", key}},
		{name: "certificate with wrong extension", cert: &uploadedFile{"site.txt", cert}, key: &uploadedFile{"site.key", key},
			wantErr: "certificate file must have one of these extensions: .pem, .crt, .cer"},
		{name: "key with certificate extension", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.crt", key},
			wantErr: "private key file must have one of these extensions: .pem, .key"},
		{name: "chain with key extension", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key},
			chain: &uploadedFile{"chain.key", intermediate}, wantErr: "chain file must have one of these extensions"},
		{name: "certificate too large", cert: &uploadedFile{"site.crt", oversized}, key: &uploadedFile{"site.key", key},
			wantErr: "certificate file must be at most 5 MB"},
		{name: "empty key", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", []byte(" \n")},
			wantErr: "private key file is empty"},
		{name: "private key inside certificate file", cert: &uploadedFile{"site.pem", append(append([]byte{}, cert...), key...)},
			key: &uploadedFile{"site.key", key}, wantErr: "certificate file must not contain a private key"},
		{name: "chain without certificates", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key},
			chain: &uploadedFile{"chain.crt", []byte("just text")}, wantErr: "chain file contains no PEM certificate"},
		{name: "private key inside chain", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key},
			chain:   &uploadedFile{"chain.crt", append(append([]byte{}, intermediate...), key...)},
			wantErr: `chain file may only contain certificates, found "PRIVATE KEY"`},
		{name: "unparseable chain certificate", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key},
			chain: &uploadedFile{"chain.crt", brokenBlock}, wantErr: "chain certificate 1 cannot be parsed"},
		{name: "expired chain certificate", cert: &uploadedFile{"site.crt", cert}, key: &uploadedFile{"site.key", key},
			chain:   &uploadedFile{"chain.crt", append(append([]byte{}, intermediate...), expiredIntermediate...)},
			wantErr: "chain certificate 2 (example.com) is expired or not yet valid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := fileHeaders(t, tt.cert, tt.key, tt.chain)
			err := validateCertificateFiles(headers[0], headers[1], headers[2])
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("valid files rejected: %v", err)
				}
				return
			}
			// Every rule must surface as an invalid certificate so the handler
			// answers 400 with the reason instead of 500.
			if !errors.Is(err, constant.ErrInvalidCertificate) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want ErrInvalidCertificate containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestCertificateUploadRejectsOversizedRequest(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("certificateFile", "site.crt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(bytes.Repeat([]byte("a"), constant.MaxCertificateRequestSize+1)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	u := &captureCertificateUpdate{}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Params = gin.Params{{Key: "id", Value: "profile-id"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/security-profile/profile-id/certificate", &body)
	c.Request.Header.Set("Content-Type", writer.FormDataContentType())
	(&Handler{Usecase: u}).UpdateCertificate(c)

	if recorder.Code != http.StatusRequestEntityTooLarge || u.called {
		t.Fatalf("status = %d, usecase called = %v, body = %s", recorder.Code, u.called, recorder.Body.String())
	}
	if want := "each certificate file must be at most 5 MB"; !strings.Contains(recorder.Body.String(), want) {
		t.Fatalf("body = %s, want it to contain %q", recorder.Body.String(), want)
	}
}
