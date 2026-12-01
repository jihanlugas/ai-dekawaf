package constant

import "errors"

var (
	ErrInvalidCertificate = errors.New("invalid certificate or private key")
	ErrInvalidSortField   = errors.New("invalid sort field")
)

const (
	FAILED_TO_CREATE_UUID = "failed to generate UUID: %w"

	ErrUnexpectedSingingMethodErr = "Unexpected signing method: %v"
	ErrForbidden                  = "Sorry, you don't have the necessary permissions to perform this action. Please check your access rights or contact your administrator for assistance."
	ErrProjectNotAvailable        = "Unable to create security profile service due to the project being either suspended or terminated."
	ErrCheckProjectAvailability   = "Failed to check project availability"

	ErrInvalidRequest           = "Invalid request"
	ErrMissingSecurityProfileID = "Missing security profile ID"

	ErrCertificateAndKeyRequired = "%w: certificate and private key are required"
	ErrCertificateValidity       = "%w: certificate is expired or not yet valid"
	ErrCertificateFileOpen       = "open %s: %w"
	ErrCertificateFileRead       = "read %s: %w"
	ErrCertificateFileCopy       = "copy %s: %w"
	ErrCertificateFileClose      = "close %s: %w"
	ErrCopyCertificateFiles      = "copy certificate files: %w"
	ErrMissingF5ClientSSLProfile = "security profile has no F5 client SSL profile"
	ErrSaveCertificateProfile    = "save security profile (certificate %s, key %s, chain %s): %w"
	ErrF5ClientSSLUpdate         = "client SSL update failed; new F5 resources retained (certificate %s, key %s, chain %s): %w"
)
