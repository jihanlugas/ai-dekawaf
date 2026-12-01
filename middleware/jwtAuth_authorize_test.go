package middleware

import (
	"ai-dekawaf/constant"
	"ai-dekawaf/response"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const testSecret = "test-secret"

func signToken(t *testing.T, secret string, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

type authResult struct {
	status       int
	message      string
	called       bool
	role         any
	userID       any
	orgID        any
	consumerID   string
	consumerType string
}

// runAuthorize sends one request with the given Authorization header through
// AuthorizeJWT to a handler that records what the middleware stored.
func runAuthorize(t *testing.T, header string) authResult {
	t.Helper()
	t.Setenv("API_SECRET", testSecret)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var res authResult
	router.Use(AuthorizeJWT())
	router.GET("/", func(c *gin.Context) {
		res.called = true
		res.role, _ = c.Get(constant.ContextUserRole)
		res.userID, _ = c.Get(constant.ContextUserID)
		res.orgID, _ = c.Get(constant.ContextOrganizationID)
		c.Status(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	router.ServeHTTP(recorder, req)

	res.status = recorder.Code
	res.consumerID = recorder.Header().Get("X-Consumer-ID")
	res.consumerType = recorder.Header().Get("X-Consumer-Type")
	if recorder.Body.Len() > 0 {
		var body response.Response
		err := json.Unmarshal(recorder.Body.Bytes(), &body)
		if err != nil {
			t.Fatalf("decode response %q: %v", recorder.Body.String(), err)
		}
		res.message = body.Message
	}
	return res
}

func TestAuthorizeJWTRejects(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	valid := signToken(t, testSecret, jwt.MapClaims{"user_id": "u1", "exp": future})
	cases := []struct {
		name, header, wantMessage string
	}{
		{"no header", "", noAuthorizationHeaderFound},
		{"other scheme", "Token " + valid, tokenAuthorizationNotValid},
		{"lowercase scheme", "bearer " + valid, tokenAuthorizationNotValid},
		{"scheme only", "Bearer", tokenAuthorizationNotValid},
		{"two spaces", "Bearer  " + valid, tokenAuthorizationNotValid},
		{"not a JWT", "Bearer not-a-jwt", tokenAuthorizationNotValid},
		{"wrong secret", "Bearer " + signToken(t, "other", jwt.MapClaims{"exp": future}), tokenAuthorizationNotValid},
		{"expired", "Bearer " + signToken(t, testSecret, jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}),
			tokenAuthorizationNotValid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runAuthorize(t, tc.header)
			if res.status != http.StatusUnauthorized || res.message != tc.wantMessage || res.called {
				t.Fatalf("status %d, message %q, handler called %v; want 401 %q",
					res.status, res.message, res.called, tc.wantMessage)
			}
		})
	}
}

func TestAuthorizeJWTAccepts(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	cases := []struct {
		name   string
		claims jwt.MapClaims
		want   authResult
	}{
		{
			name:   "customer",
			claims: jwt.MapClaims{"user_id": "u1", "role": "Owner", "organization_id": "o1", "exp": future},
			want:   authResult{role: "Owner", userID: "u1", orgID: "o1", consumerID: "u1", consumerType: "customer"},
		},
		{
			name:   "superadmin",
			claims: jwt.MapClaims{"user_id": "u2", "role": "Superadmin", "exp": future},
			want:   authResult{role: "Superadmin", userID: "u2", consumerID: "u2", consumerType: "admin"},
		},
		{
			name:   "god mode",
			claims: jwt.MapClaims{"user_id": "u3", "role": "GodMode", "exp": future},
			want:   authResult{role: "GodMode", userID: "u3", consumerID: "u3", consumerType: "admin"},
		},
		{
			// Current behaviour: a missing role is stored as fmt's "%!s(<nil>)".
			name:   "no role or user",
			claims: jwt.MapClaims{"exp": future},
			want:   authResult{role: "%!s(<nil>)", consumerType: "customer"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runAuthorize(t, "Bearer "+signToken(t, testSecret, tc.claims))
			tc.want.status, tc.want.called = http.StatusOK, true
			if res != tc.want {
				t.Fatalf("got  %+v\nwant %+v", res, tc.want)
			}
		})
	}
}
