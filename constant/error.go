package constant

import "errors"

var (
	ErrInvalidCertificate = errors.New("invalid certificate or private key")
	ErrInvalidSortField   = errors.New("invalid sort field")
	// ErrSecurityProfilePending is returned when another operation on the
	// security profile is still running.
	ErrSecurityProfilePending = errors.New("security profile is still being processed, please try again later")

	// Whitelist IP errors returned to the client.
	ErrWhitelistIPExists       = errors.New("IP address is already whitelisted")
	ErrWhitelistIPNotFound     = errors.New("whitelisted IP address not found")
	ErrWhitelistLastIP         = errors.New("the last whitelisted IP cannot be deleted while the whitelist is enforced, because every visitor would be blocked")
	ErrWhitelistNotAvailable   = errors.New("whitelist is not available for this security profile")
	ErrSupportIDNotFound       = errors.New("no request with this support ID was found")
	ErrSupportIDOtherProfile   = errors.New("the request with this support ID does not belong to this security profile")
	ErrSuperAdminOnly          = errors.New("only a Super Admin can change the whitelist")
	ErrInvalidWhitelistAddress = errors.New("invalid IP address or CIDR range")
	ErrWhitelistRangeTooWide   = errors.New("the CIDR range is too wide: use a prefix of at least /16 for IPv4 or /48 for IPv6")
	ErrWhitelistDisabled       = errors.New("whitelist is already disabled")
	ErrWhitelistNotDisabled    = errors.New("whitelist is not disabled")
	ErrWhitelistEmpty          = errors.New("an empty whitelist cannot be enforced, because every visitor would be blocked")
	ErrWhitelistNotStartable   = errors.New("a learning period can only start while the whitelist is off or disabled")
	ErrWhitelistLearningOff    = errors.New("whitelist learning is not configured on this server")
	ErrSecurityProfileNoVS     = errors.New("security profile has no virtual server on F5")
)

const (
	FAILED_TO_CREATE_UUID = "failed to generate UUID: %w"

	ErrUnexpectedSingingMethodErr = "Unexpected signing method: %v"
	ErrForbidden                  = "Sorry, you don't have the necessary permissions to perform this action. Please check your access rights or contact your administrator for assistance."
	ErrProjectNotAvailable        = "Unable to create security profile service due to the project being either suspended or terminated."
	ErrCheckProjectAvailability   = "Failed to check project availability"

	ErrTrims                    = "Failed to process request"
	ErrInvalidRequest           = "Invalid request"
	ErrMissingSecurityProfileID = "Missing security profile ID"

	ErrCertificateAndKeyRequired = "%w: certificate and private key are required"
	ErrCertificateValidity       = "%w: certificate is expired or not yet valid"
	ErrCertificateFileType       = "%w: %s file must have one of these extensions: %s"
	ErrCertificateFileTooLarge   = "%w: %s file must be at most %d MB"
	ErrCertificateFileEmpty      = "%w: %s file is empty"
	ErrCertificateFileHasKey     = "%w: certificate file must not contain a private key"
	ErrChainNoCertificate        = "%w: chain file contains no PEM certificate"
	ErrChainNotCertificate       = "%w: chain file may only contain certificates, found %q"
	ErrChainParse                = "%w: chain certificate %d cannot be parsed: %v"
	ErrChainValidity             = "%w: chain certificate %d (%s) is expired or not yet valid"
	ErrCertificateFileOpen       = "open %s: %w"
	ErrCertificateFileRead       = "read %s: %w"
	ErrCertificateFileCopy       = "copy %s: %w"
	ErrCertificateFileClose      = "close %s: %w"
	ErrCopyCertificateFiles      = "copy certificate files: %w"
	ErrMissingF5ClientSSLProfile = "security profile has no F5 client SSL profile"
	ErrSaveCertificateProfile    = "save security profile (certificate %s, key %s, chain %s): %w"
	ErrMissingF5Policy           = "security profile has no F5 security policy"
	ErrApplyPolicyFailed         = "apply policy %s failed: %s"
	ErrApplyPolicyTimeout        = "apply policy %s did not finish within %s (last status %q)"
	ErrF5ClientSSLUpdate         = "client SSL update failed; new F5 resources retained (certificate %s, key %s, chain %s): %w"

	// Message for a certificate upload whose request body exceeds the limit.
	ErrCertificateRequestTooLarge = "Request is too large; each certificate file must be at most %d MB"
)
