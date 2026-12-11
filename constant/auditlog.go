package constant

// Labels written to the audit log.
const (
	AuditServiceTypeDekaWaf                     = "Deka Waf"
	AuditServiceNameSecurityProfile             = "Security Profile"
	AuditMethodCreateSecurityProfile            = "Create Security Profile"
	AuditMethodDeleteSecurityProfile            = "Delete Security Profile"
	AuditMethodUpdateSecurityProfileCertificate = "Update Security Profile Certificate"
	AuditMethodUpdateSecurityProfile            = "Update Security Profile"

	AuditServiceNameWhitelistIP       = "Whitelist IP"
	AuditMethodAddWhitelistIP         = "Add Whitelist IP"
	AuditMethodDeleteWhitelistIP      = "Delete Whitelist IP"
	AuditMethodSmartResolveWhitelist  = "Smart Resolve Whitelist IP"
	AuditMethodLearnWhitelistIP       = "Learn Whitelist IP"
	AuditMethodEnforceWhitelist       = "Enforce Whitelist IP"
	AuditMethodStartWhitelistLearning = "Start Whitelist Learning Period"
	AuditMethodDisableWhitelist       = "Disable Whitelist IP"
	AuditMethodEnableWhitelist        = "Enable Whitelist IP"
)

// AuditSystemUserID is the user ID of audit entries written by background jobs,
// which run without a signed-in user.
const AuditSystemUserID = "00000000-0000-0000-0000-000000000000"
