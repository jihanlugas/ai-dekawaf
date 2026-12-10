package httpclient

import (
	"strings"
	"testing"
)

func TestFormatBodyRedactsCredentials(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		secrets   []string
		keepParts []string
	}{
		{
			name:      "F5 login request",
			body:      `{"username":"admin","password":"s3cret-pass","loginProviderName":"tmos"}`,
			secrets:   []string{"s3cret-pass"},
			keepParts: []string{`"username": "admin"`, `"password": "[REDACTED]"`},
		},
		{
			name:      "F5 login response keeps token metadata",
			body:      `{"username":"admin","token":{"token":"ABCDEF123","timeout":1200,"expirationMicros":1794899852000000}}`,
			secrets:   []string{"ABCDEF123"},
			keepParts: []string{`"token": "[REDACTED]"`, `"timeout": 1200`, `"expirationMicros": 1794899852000000`},
		},
		{
			name:      "nested arrays and mixed case keys",
			body:      `{"items":[{"Password":"p1"},{"refreshToken":"r1","name":"x"}]}`,
			secrets:   []string{"p1", "r1"},
			keepParts: []string{`"name": "x"`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatBody([]byte(tc.body))
			for _, secret := range tc.secrets {
				if strings.Contains(got, secret) {
					t.Errorf("secret %q logged:\n%s", secret, got)
				}
			}
			for _, part := range tc.keepParts {
				if !strings.Contains(got, part) {
					t.Errorf("missing %q in:\n%s", part, got)
				}
			}
		})
	}
}

func TestFormatBodyDoesNotLogNonJSON(t *testing.T) {
	got := formatBody([]byte("password=s3cret"))
	if strings.Contains(got, "s3cret") || got != "(non-JSON body, 15 bytes)" {
		t.Fatalf("formatBody = %q", got)
	}
	if got := formatBody(nil); got != "(empty)" {
		t.Fatalf("empty body = %q", got)
	}
}
