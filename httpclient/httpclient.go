package httpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

var client *http.Client

type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    interface{}
	Reader  io.Reader
	Length  int64
}

type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

func init() {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	client = &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}
}

func do(ctx context.Context, req Request) (*Response, error) {
	var body io.Reader

	if req.Reader != nil {
		body = req.Reader
		log.Printf("--- HTTP Request ---\n%s %s\nBody: (stream)", req.Method, req.URL)
	} else if req.Body != nil {
		payload, err := json.Marshal(req.Body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}

		body = bytes.NewBuffer(payload)
		log.Printf("--- HTTP Request ---\n%s %s\nBody:\n%s", req.Method, req.URL, formatBody(payload))
	} else {
		log.Printf("--- HTTP Request ---\n%s %s\nBody: (empty)", req.Method, req.URL)
	}

	httpReq, err := http.NewRequestWithContext(
		ctx,
		req.Method,
		req.URL,
		body,
	)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if req.Reader != nil && req.Length > 0 {
		httpReq.ContentLength = req.Length
	}

	for key, value := range req.Headers {
		httpReq.Header.Set(key, value)
	}

	if req.Body != nil && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("execute request: %w", err)
	}
	defer httpResp.Body.Close()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	log.Printf("--- HTTP Response ---\nStatus: %s\nBody:\n%s", httpResp.Status, formatBody(respBody))

	return &Response{
		StatusCode: httpResp.StatusCode,
		Headers:    httpResp.Header,
		Body:       respBody,
	}, nil
}

// redactedValue replaces the value of a sensitive field in logged bodies.
const redactedValue = "[REDACTED]"

// sensitiveKeys are JSON field names whose string values must never be logged,
// compared case-insensitively. They cover the F5 login request (password) and
// its response (token.token), which would otherwise print credentials.
var sensitiveKeys = map[string]bool{
	"password":     true,
	"passphrase":   true,
	"token":        true,
	"refreshtoken": true,
	"secret":       true,
	"apikey":       true,
}

// redact returns v with the string values of sensitive keys replaced. Objects
// under a sensitive key are walked rather than replaced, so non-secret fields
// such as a token's expiration stay visible.
func redact(v interface{}) interface{} {
	switch value := v.(type) {
	case map[string]interface{}:
		for key, field := range value {
			if _, isString := field.(string); isString && sensitiveKeys[strings.ToLower(key)] {
				value[key] = redactedValue
				continue
			}
			value[key] = redact(field)
		}
		return value
	case []interface{}:
		for i, item := range value {
			value[i] = redact(item)
		}
		return value
	default:
		return v
	}
}

// formatBody returns body for logging: JSON is indented with sensitive values
// redacted. A body that is not JSON is not logged at all, because it cannot be
// redacted safely.
func formatBody(body []byte) string {
	if len(body) == 0 {
		return "(empty)"
	}

	// UseNumber keeps large numbers (such as F5 microsecond timestamps) as written.
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var parsed interface{}
	err := decoder.Decode(&parsed)
	if err != nil {
		return fmt.Sprintf("(non-JSON body, %d bytes)", len(body))
	}

	pretty, err := json.MarshalIndent(redact(parsed), "", "  ")
	if err != nil {
		return fmt.Sprintf("(unloggable body, %d bytes)", len(body))
	}
	return string(pretty)
}

func Get(ctx context.Context, url string, headers map[string]string) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodGet,
		URL:     url,
		Headers: headers,
	})
}

func Post(ctx context.Context, url string, headers map[string]string, payload interface{}) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodPost,
		URL:     url,
		Headers: headers,
		Body:    payload,
	})
}

func PostReader(ctx context.Context, url string, headers map[string]string, body io.Reader, contentLength int64) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodPost,
		URL:     url,
		Headers: headers,
		Reader:  body,
		Length:  contentLength,
	})
}

func Put(ctx context.Context, url string, headers map[string]string, payload interface{}) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodPut,
		URL:     url,
		Headers: headers,
		Body:    payload,
	})
}

func Delete(ctx context.Context, url string, headers map[string]string) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodDelete,
		URL:     url,
		Headers: headers,
	})
}

func Patch(ctx context.Context, url string, headers map[string]string, payload interface{}) (*Response, error) {
	return do(ctx, Request{
		Method:  http.MethodPatch,
		URL:     url,
		Headers: headers,
		Body:    payload,
	})
}
