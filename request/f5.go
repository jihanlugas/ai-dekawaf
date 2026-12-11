package request

type F5Login struct {
	Username          string `json:"username"`
	Password          string `json:"password"`
	LoginProviderName string `json:"loginProviderName"`
}

type F5CreateNode struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type F5CreatePool struct {
	Name    string `json:"name"`
	Members []struct {
		Name string `json:"name"`
	} `json:"members"`
}

type F5CreateSecurityPolicy struct {
	Name                 string `json:"name"`
	ApplicationLanguage  string `json:"applicationLanguage"`
	EnforcementMode      string `json:"enforcementMode"`
	CaseInsensitive      bool   `json:"caseInsensitive"`
	ProtocolIndependent  bool   `json:"protocolIndependent"`
	Active               bool   `json:"active"`
	PolicyBuilderEnabled bool   `json:"policyBuilderEnabled"`
}

type F5AssignSecurityPolicyToVS struct {
	VirtualServers []string `json:"virtualServers"`
}

type F5UpdatePolicyEnforcementMode struct {
	EnforcementMode string `json:"enforcementMode"`
}

type F5ApplyPolicy struct {
	PolicyReference PolicyReference `json:"policyReference"`
}

type PolicyReference struct {
	Link *string `json:"link,omitempty"`
	// FullPath *string `json:"fullPath,omitempty"`
}

type F5Link struct {
	Link string `json:"link"`
}

type F5AssignServerTecnologyToSecurityPolicy struct {
	ServerTechnologyReference F5Link `json:"serverTechnologyReference"`
}

type F5SetLearningModePolicy struct {
	LearningMode string `json:"learningMode"`
}

type F5AttachBotDefenseandLogProfileToVS struct {
	SecurityLogProfiles []string `json:"securityLogProfiles"`
	BotDefenseProfile   F5Link   `json:"botDefenseProfile"`
}

type F5Install struct {
	Command       string `json:"command"`
	Name          string `json:"name"`
	FromLocalFile string `json:"from-local-file"`
}

// F5CertKeyChain is one certificate, key and optional chain of a client SSL profile.
type F5CertKeyChain struct {
	Name  string `json:"name"`
	Cert  string `json:"cert"`
	Key   string `json:"key"`
	Chain string `json:"chain"`
}

type F5CreateSslSecurityProfile struct {
	Name         string           `json:"name"`
	DefaultsFrom string           `json:"defaultsFrom"`
	CertKeyChain []F5CertKeyChain `json:"certKeyChain"`
}

type F5UpdateSslSecurityProfile struct {
	CertKeyChain []F5CertKeyChain `json:"certKeyChain"`
}

type F5ActiveSNI struct {
	ServerName string `json:"serverName"`
	SniDefault string `json:"sniDefault"`
}

type F5CreateVS struct {
	Name                     string                     `json:"name"`
	Partition                string                     `json:"partition"`
	Destination              string                     `json:"destination"`
	Mask                     string                     `json:"mask"`
	IPProtocol               string                     `json:"ipProtocol"`
	Pool                     string                     `json:"pool"`
	SourceAddressTranslation F5SourceAddressTranslation `json:"sourceAddressTranslation"`
	Profiles                 []F5VSProfile              `json:"profiles"`
}

// F5SourceAddressTranslation is the SNAT setting of a virtual server.
// "automap" makes F5 use its own self IP as the source address towards the pool,
// so the origin server replies through F5 wherever it is hosted.
type F5SourceAddressTranslation struct {
	Type string `json:"type"`
}

type F5VSProfile struct {
	Name    string `json:"name"`
	Context string `json:"context"`
}

// F5PatchVSSecurity changes the security settings of a virtual server.
// PATCH replaces the whole securityLogProfiles list, so it must hold every log
// profile the virtual server keeps.
// F5NoFirewallPolicy as F5PatchVSSecurity.FwEnforcedPolicy removes the
// enforced firewall policy from the virtual server.
const F5NoFirewallPolicy = "none"

type F5PatchVSSecurity struct {
	SecurityLogProfiles []string `json:"securityLogProfiles"`
	FwEnforcedPolicy    string   `json:"fwEnforcedPolicy,omitempty"`
}

// F5ASMEventQuery selects logged ASM requests of one virtual server.
type F5ASMEventQuery struct {
	VirtualServerName string
	// Since, when set, keeps only requests logged at or after this time.
	Since string
	// ExcludeBlocked leaves out the requests ASM blocked.
	ExcludeBlocked bool
	Top            int
	Skip           int
}

type F5AddressListAddress struct {
	Name string `json:"name"`
}

type F5CreateAddressList struct {
	Name      string                 `json:"name"`
	Partition string                 `json:"partition"`
	Addresses []F5AddressListAddress `json:"addresses"`
}

// F5UpdateAddressList replaces every address of an address list.
type F5UpdateAddressList struct {
	Addresses []F5AddressListAddress `json:"addresses"`
}

type F5FirewallRuleSource struct {
	AddressLists []string `json:"addressLists,omitempty"`
}

// F5FirewallRuleLast as F5FirewallRule.PlaceAfter adds a rule at the end of
// the policy. F5 accepts it for one rule per request only.
const F5FirewallRuleLast = "last"

type F5FirewallRule struct {
	Name       string `json:"name"`
	Action     string `json:"action"`
	IPProtocol string `json:"ipProtocol,omitempty"`
	// PlaceAfter is required by F5 for every rule created with its policy
	// (BIG-IP 17.1 rejects a rule without placeAfter or placeBefore): "last"
	// for one rule, the name of an earlier rule for the others.
	PlaceAfter string                `json:"placeAfter,omitempty"`
	Source     *F5FirewallRuleSource `json:"source,omitempty"`
}

// F5CreateFirewallPolicy creates an AFM policy with its rules in one request;
// F5 evaluates the rules in list order.
type F5CreateFirewallPolicy struct {
	Name      string           `json:"name"`
	Partition string           `json:"partition"`
	Rules     []F5FirewallRule `json:"rules"`
}
