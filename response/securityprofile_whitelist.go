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
