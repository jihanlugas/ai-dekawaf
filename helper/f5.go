package helper

import (
	"log"
	"strings"
	"time"
)

func LogF5Request[T any](name string, fn func() (T, error)) (T, error) {
	start := time.Now()

	log.Printf("[F5] START %s", name)

	result, err := fn()

	duration := time.Since(start)

	if err != nil {
		log.Printf("[F5] END %s | duration=%s | status=failed | error=%v \n",
			name, duration, err)
		return result, err
	}

	log.Printf("[F5] END %s | duration=%s | status=success \n\n",
		name, duration)

	return result, nil
}

// normalizeF5Name removes the quotes F5 puts around names with spaces, such as
// "\"/Common/Log all requests\"" in a virtual server's securityLogProfiles.
func normalizeF5Name(name string) string {
	return strings.Trim(name, `"`)
}

// WithF5LogProfile returns profiles with name added once. Names are compared
// without the quotes F5 may add.
func WithF5LogProfile(profiles []string, name string) []string {
	result := WithoutF5LogProfile(profiles, name)
	return append(result, name)
}

// WithoutF5LogProfile returns profiles without name, unquoted and never nil, so
// the result can be sent as a full securityLogProfiles list.
func WithoutF5LogProfile(profiles []string, name string) []string {
	result := make([]string, 0, len(profiles)+1)
	for _, profile := range profiles {
		profile = normalizeF5Name(profile)
		if profile != normalizeF5Name(name) {
			result = append(result, profile)
		}
	}
	return result
}
