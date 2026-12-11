package response

import (
	"ai-dekawaf/model"
	"time"
)

// WhitelistIPPage is a page of whitelisted IPs with the whitelist state of the
// security profile.
type WhitelistIPPage struct {
	WhitelistState    model.WhitelistState `json:"whitelistState"`
	LearningStartedAt *time.Time           `json:"learningStartedAt"`
	LearningEndsAt    *time.Time           `json:"learningEndsAt"`
	*Pagination
}

// WhitelistStatus is the whitelist state of a security profile after it was
// disabled or enabled.
type WhitelistStatus struct {
	WhitelistState model.WhitelistState `json:"whitelistState"`
}
