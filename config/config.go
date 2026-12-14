package config

import (
	"log"
	"os"
	"time"
)

// LearningLogProfile is the F5 logging profile attached to a virtual server
// during the Whitelist IP learning period (SRS FR-DWAF-0035, WI V2.0 D.1). It
// must log all requests. NOC creates it once on F5; it is not created by the
// Portal. When F5_LEARNING_LOG_PROFILE is empty, new security profiles get no
// learning period and the Whitelist IP feature stays off.
func LearningLogProfile() string {
	return os.Getenv("F5_LEARNING_LOG_PROFILE")
}

const (
	defaultLearningPeriod     = 7 * 24 * time.Hour
	defaultWhitelistPollEvery = 5 * time.Minute
)

// LearningPeriod is how long the Whitelist IP learning period lasts, counted
// from the first logged request. SRS FR-DWAF-0035 sets 7 days;
// F5_WHITELIST_LEARNING_PERIOD (a Go duration such as "1h") shortens it for
// testing.
func LearningPeriod() time.Duration {
	return durationEnv("F5_WHITELIST_LEARNING_PERIOD", defaultLearningPeriod)
}

// WhitelistPollInterval is how often the whitelist worker reads new F5 request
// logs (F5_WHITELIST_POLL_INTERVAL, default 5m).
func WhitelistPollInterval() time.Duration {
	return durationEnv("F5_WHITELIST_POLL_INTERVAL", defaultWhitelistPollEvery)
}

func durationEnv(name string, fallback time.Duration) time.Duration {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		log.Printf("invalid %s, using %s", name, fallback)
		return fallback
	}
	return duration
}
