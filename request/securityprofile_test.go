package request

import (
	"mime/multipart"
	"strings"
	"testing"

	"ai-dekawaf/validator"
)

func validCreateSecurityProfile() CreateSecurityProfile {
	return CreateSecurityProfile{
		ProjectID:       "project",
		Name:            "profile",
		Domain:          "example.com",
		Node:            "192.0.2.2",
		Port:            "443",
		Destination:     "192.0.2.1",
		EnforcementMode: "blocking",
		CertificateFile: &multipart.FileHeader{Filename: "cert.pem"},
		KeyFile:         &multipart.FileHeader{Filename: "key.pem"},
	}
}

// domainOfLength builds a valid domain name that is exactly n characters long.
func domainOfLength(n int) string {
	const tld = ".com"
	return strings.Repeat("a", n-len(tld)) + tld
}

func TestCreateSecurityProfileFieldLength(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*CreateSecurityProfile)
		field   string
		wantErr string
	}{
		{"name 6 chars", func(r *CreateSecurityProfile) { r.Name = strings.Repeat("a", 6) }, "", ""},
		{"name 60 chars", func(r *CreateSecurityProfile) { r.Name = strings.Repeat("a", 60) }, "", ""},
		{"name 5 chars", func(r *CreateSecurityProfile) { r.Name = strings.Repeat("a", 5) }, "Name", "field must be at least 6 characters long"},
		{"name 61 chars", func(r *CreateSecurityProfile) { r.Name = strings.Repeat("a", 61) }, "Name", "field must be at most 60 characters long"},
		{"description empty", func(r *CreateSecurityProfile) { r.Description = "" }, "", ""},
		{"description 200 chars", func(r *CreateSecurityProfile) { r.Description = strings.Repeat("a", 200) }, "", ""},
		{"description 201 chars", func(r *CreateSecurityProfile) { r.Description = strings.Repeat("a", 201) }, "Description", "field must be at most 200 characters long"},
		{"domain 60 chars", func(r *CreateSecurityProfile) { r.Domain = domainOfLength(60) }, "", ""},
		{"domain 61 chars", func(r *CreateSecurityProfile) { r.Domain = domainOfLength(61) }, "Domain", "field must be at most 60 characters long"},
		{"destination 61 chars", func(r *CreateSecurityProfile) { r.Destination = strings.Repeat("1", 61) }, "Destination", "field must be at most 60 characters long"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validCreateSecurityProfile()
			tc.mutate(&req)
			errs := validator.MapValidationErrors(validator.Validator.Struct(req))

			if tc.field == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected validation errors: %v", errs)
				}
				return
			}
			if got := errs[tc.field]; got != tc.wantErr {
				t.Fatalf("%s error = %q, want %q (all errors: %v)", tc.field, got, tc.wantErr, errs)
			}
		})
	}
}

func TestCreateSecurityProfilePort(t *testing.T) {
	cases := []struct {
		port    string
		wantErr bool
	}{
		{"80", false}, {"443", false}, {"8080", true}, {"", true},
	}
	for _, tc := range cases {
		t.Run("port "+tc.port, func(t *testing.T) {
			req := validCreateSecurityProfile()
			req.Port = tc.port
			errs := validator.MapValidationErrors(validator.Validator.Struct(req))
			if _, got := errs["Port"]; got != tc.wantErr {
				t.Fatalf("port %q: error = %v, want error %v (all errors: %v)", tc.port, got, tc.wantErr, errs)
			}
		})
	}
}
