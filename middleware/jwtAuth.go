package middleware

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"ai-dekawaf/constant"
	"ai-dekawaf/logger"
	"ai-dekawaf/response"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const (
	noAuthorizationHeaderFound = "No Authorization header found"
	tokenAuthorizationNotValid = "Token authorization not valid"
)

type bodyLogWriter struct {
	gin.ResponseWriter
	body *bytes.Buffer
}

// AuthorizeJWT validates the token user given, return 401 if not valid
func AuthorizeJWT() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		debugPrintAuthHeader(authHeader)
		if authHeader == "" {
			err := errors.New("Token not found.")
			logger.Error(noAuthorizationHeaderFound, err)
			response.ErrorAbort(c, http.StatusUnauthorized, noAuthorizationHeaderFound, err, nil)
			return
		}

		tokenString, ok := bearerToken(authHeader)
		if !ok {
			logger.Error(tokenAuthorizationNotValid, nil)
			response.ErrorAbort(c, http.StatusUnauthorized, tokenAuthorizationNotValid, nil, nil)
			return
		}

		token, err := validateToken(tokenString)
		if err != nil {
			logger.Error(tokenAuthorizationNotValid, nil)
			response.ErrorAbort(c, http.StatusUnauthorized, tokenAuthorizationNotValid, err, nil)
			return
		}
		if !token.Valid {
			logger.Error(noAuthorizationHeaderFound, err)
			response.ErrorAbort(c, http.StatusUnauthorized, "Not Valid Token or Token Expired", err, nil)
			return
		}

		setClaims(c, token.Claims.(jwt.MapClaims))
		c.Next()
	}
}

// bearerToken returns the token of an "Authorization: Bearer <token>" header.
// The header must be exactly the scheme and the token separated by one space.
func bearerToken(header string) (string, bool) {
	parts := strings.Split(header, " ")
	if len(parts) != 2 || parts[0] != "Bearer" {
		return "", false
	}
	return strings.TrimSpace(parts[1]), true
}

// setClaims stores the token claims in the request context and sets the
// X-Consumer-ID and X-Consumer-Type headers used by the Prometheus metrics.
func setClaims(c *gin.Context, claims jwt.MapClaims) {
	if userID, ok := claims["user_id"].(string); ok && userID != "" {
		c.Writer.Header().Set("X-Consumer-ID", userID)
	}
	if role, ok := claims["role"].(string); ok && (role == "Superadmin" || role == "GodMode") {
		c.Writer.Header().Set("X-Consumer-Type", "admin")
	} else {
		c.Writer.Header().Set("X-Consumer-Type", "customer")
	}

	c.Set(constant.ContextUserRole, fmt.Sprintf("%s", claims["role"]))
	c.Set(constant.ContextUserID, claims["user_id"])
	c.Set(constant.ContextOrganizationID, claims["organization_id"])
}

// debugPrintAuthHeader prints the Authorization header only in local development,
// because it carries the full bearer token.
func debugPrintAuthHeader(authHeader string) {
	if os.Getenv("ENV") == "local" {
		fmt.Println("Authorization Header:", authHeader)
	}
}

func validateToken(token string) (*jwt.Token, error) {
	// WithIssuedAt keeps v3 behaviour: tokens with an "iat" in the future are rejected.
	return jwt.Parse(token, func(jwtT *jwt.Token) (any, error) {
		if _, ok := jwtT.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("Unexpected signing method %v", jwtT.Header["alg"])
		}
		return []byte(os.Getenv("API_SECRET")), nil
	}, jwt.WithIssuedAt())
}

// GetOrganizationID returns the organization ID from the gin context.
func GetOrganizationID(c *gin.Context) string {
	return c.GetString(constant.ContextOrganizationID)
}

// GetUser returns the user information from the gin context.
func GetUserID(c *gin.Context) string {
	return c.GetString(constant.ContextUserID)
}

// GetUserRole returns the user role from the gin context.
func GetUserRole(c *gin.Context) string {
	return c.GetString(constant.ContextUserRole)
}

// GetRoleName returns the role name from the role ID.
func GetRoleName(id int64) string {
	switch id {
	case 1:
		return "Owner"
	case 2:
		return "Member"
	case 3:
		return "Customer-Care"
	case 99:
		return "Superadmin"
	case 100:
		return "GodMode"
	default:
		return ""
	}
}
