// Package output defines the core data types shared across all ReconX modules.
package output

import "time"

// ScanResult holds the complete scan data for a single host.
type ScanResult struct {
	IP          string       `json:"ip"`
	Hostname    string       `json:"hostname,omitempty"`
	MAC         string       `json:"mac,omitempty"`
	Vendor      string       `json:"vendor,omitempty"`
	OS          []OSMatch    `json:"os,omitempty"`
	Ports       []PortResult `json:"ports,omitempty"`
	DNS         *DNSResult   `json:"dns,omitempty"`
	HTTP        []HTTPResult `json:"http,omitempty"`
	SMB         *SMBResult   `json:"smb,omitempty"`
	SNMP        *SNMPResult  `json:"snmp,omitempty"`
	SSL         []SSLResult  `json:"ssl_audit,omitempty"`
	WHOIS       *WHOISResult `json:"whois,omitempty"`
	LDAP        *LDAPResult  `json:"ldap,omitempty"`
	RDP         *RDPResult   `json:"rdp,omitempty"`
	SSH         *SSHResult   `json:"ssh,omitempty"`
	MySQL       *MySQLResult `json:"mysql,omitempty"`
	FTP         *FTPResult   `json:"ftp,omitempty"`
	Redis       *RedisResult `json:"redis,omitempty"`
	MongoDB     *MongoResult `json:"mongodb,omitempty"`
	OverallRisk string       `json:"overall_risk"`
	RiskSummary *RiskSummary `json:"risk_summary"`
}

// OSMatch represents an OS detection match from nmap.
type OSMatch struct {
	Name     string `json:"name"`
	Accuracy string `json:"accuracy,omitempty"`
	Family   string `json:"family,omitempty"`
}

// PortResult holds scan data for a single open port.
type PortResult struct {
	Port      int         `json:"port"`
	Protocol  string      `json:"protocol"`
	Service   string      `json:"service"`
	Product   string      `json:"product,omitempty"`
	Version   string      `json:"version,omitempty"`
	CPE       string      `json:"cpe,omitempty"`
	State     string      `json:"state"`
	Banner    string      `json:"banner,omitempty"`
	CVEs      []CVEResult `json:"cves,omitempty"`
	Risk      string      `json:"risk"`
	RiskFlags []string    `json:"risk_flags,omitempty"`
}

// CVEResult holds enriched CVE data.
type CVEResult struct {
	ID           string      `json:"id"`
	Description  string      `json:"description"`
	CVSSScore    float64     `json:"cvss_score,omitempty"`
	Severity     string      `json:"severity"`
	AttackVector string      `json:"attack_vector,omitempty"`
	VulnType     string      `json:"vuln_type"`
	HasExploit   bool        `json:"has_exploit"`
	CISAKEV      bool        `json:"cisa_kev"`
	EPSSScore    float64     `json:"epss_score,omitempty"`
	EPSSPct      int         `json:"epss_pct,omitempty"`
	PoCRepos     []PoCRepo   `json:"poc_repos,omitempty"`
	References   []Reference `json:"references,omitempty"`
	VulnStatus   string      `json:"vuln_status,omitempty"`
}

// PoCRepo represents a GitHub PoC repository reference.
type PoCRepo struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	Stars       int    `json:"stars"`
	Language    string `json:"language,omitempty"`
	PushedAt    string `json:"pushed_at,omitempty"`
}

// Reference holds a CVE reference link.
type Reference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// RiskSummary aggregates risk metrics for a host.
type RiskSummary struct {
	SeverityCounts  map[string]int `json:"severity_counts"`
	ExploitableCVEs int            `json:"exploitable_cves"`
	CISAKEVCount    int            `json:"cisa_kev_count"`
	Overall         string         `json:"overall"`
}

// DNSResult holds DNS enumeration data.
type DNSResult struct {
	Records      []DNSRecord `json:"records,omitempty"`
	Subdomains   []string    `json:"subdomains,omitempty"`
	ZoneTransfer bool        `json:"zone_transfer"`
}

// DNSRecord represents a single DNS record.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// HTTPResult holds HTTP probe data.
type HTTPResult struct {
	URL            string            `json:"url"`
	Port           int               `json:"port"`
	StatusCode     int               `json:"status_code"`
	Server         string            `json:"server,omitempty"`
	Title          string            `json:"title,omitempty"`
	Technologies   []string          `json:"technologies,omitempty"`
	MissingHeaders []string          `json:"missing_headers,omitempty"`
	TLS            *TLSInfo          `json:"tls,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
}

// TLSInfo holds TLS certificate information.
type TLSInfo struct {
	Version      string   `json:"version,omitempty"`
	Expired      bool     `json:"expired"`
	ExpiryDate   string   `json:"expiry_date,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	Subject      string   `json:"subject,omitempty"`
	WeakProtocol bool     `json:"weak_protocol"`
	WeakCiphers  []string `json:"weak_ciphers,omitempty"`
}

// SMBResult holds SMB enumeration data.
type SMBResult struct {
	OS      string     `json:"os,omitempty"`
	Signing string     `json:"signing,omitempty"`
	Shares  []SMBShare `json:"shares,omitempty"`
	Vulns   []SMBVuln  `json:"vulns,omitempty"`
}

// SMBShare represents an SMB share.
type SMBShare struct {
	Name    string `json:"name"`
	Access  string `json:"access"`
	Comment string `json:"comment,omitempty"`
}

// SMBVuln represents an SMB vulnerability finding.
type SMBVuln struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

// SNMPResult holds SNMP enumeration data.
type SNMPResult struct {
	Community  string   `json:"community,omitempty"`
	Version    string   `json:"version,omitempty"`
	SysDescr   string   `json:"sys_descr,omitempty"`
	SysName    string   `json:"sys_name,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
}

// SSLResult holds SSL/TLS audit data.
type SSLResult struct {
	Port          int       `json:"port"`
	Protocols     []string  `json:"protocols,omitempty"`
	WeakProtocols []string  `json:"weak_protocols,omitempty"`
	WeakCiphers   []string  `json:"weak_ciphers,omitempty"`
	Vulns         []SSLFind `json:"vulns,omitempty"`
}

// SSLFind represents an SSL vulnerability.
type SSLFind struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

// WHOISResult holds WHOIS/ASN lookup data.
type WHOISResult struct {
	Organization string `json:"organization,omitempty"`
	Country      string `json:"country,omitempty"`
	ASN          string `json:"asn,omitempty"`
	ASNOrg       string `json:"asn_org,omitempty"`
	NetRange     string `json:"net_range,omitempty"`
}

// LDAPResult holds LDAP enumeration data.
type LDAPResult struct {
	AnonymousBind bool   `json:"anonymous_bind"`
	Domain        string `json:"domain,omitempty"`
	DomainSID     string `json:"domain_sid,omitempty"`
	NamingContext string `json:"naming_context,omitempty"`
	Users         int    `json:"users,omitempty"`
}

// RDPResult holds RDP enumeration data.
type RDPResult struct {
	NLAEnabled      bool   `json:"nla_enabled"`
	EncryptionLevel string `json:"encryption_level,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	BlueKeepVuln    bool   `json:"bluekeep_vuln"`
}

// SSHResult holds SSH enumeration data.
type SSHResult struct {
	Banner      string   `json:"banner,omitempty"`
	Algorithms  []string `json:"algorithms,omitempty"`
	WeakKEX     []string `json:"weak_kex,omitempty"`
	WeakCiphers []string `json:"weak_ciphers,omitempty"`
	AuthMethods []string `json:"auth_methods,omitempty"`
}

// MySQLResult holds MySQL enumeration data.
type MySQLResult struct {
	Version    string `json:"version,omitempty"`
	EmptyRoot  bool   `json:"empty_root"`
	AuthPlugin string `json:"auth_plugin,omitempty"`
	SSLEnabled bool   `json:"ssl_enabled"`
}

// FTPResult holds FTP enumeration data.
type FTPResult struct {
	Banner     string `json:"banner,omitempty"`
	Anonymous  bool   `json:"anonymous"`
	TLSEnabled bool   `json:"tls_enabled"`
}

// RedisResult holds Redis enumeration data.
type RedisResult struct {
	Version       string   `json:"version,omitempty"`
	AuthRequired  bool     `json:"auth_required"`
	OS            string   `json:"os,omitempty"`
	DangerousCmds []string `json:"dangerous_cmds,omitempty"`
}

// MongoResult holds MongoDB enumeration data.
type MongoResult struct {
	Version     string                 `json:"version,omitempty"`
	AuthEnabled bool                   `json:"auth_enabled"`
	BuildInfo   map[string]interface{} `json:"build_info,omitempty"`
}

// ScanMeta holds metadata about the scan run.
type ScanMeta struct {
	Target         string    `json:"target"`
	Profile        string    `json:"profile"`
	Ports          string    `json:"ports"`
	Modules        []string  `json:"modules"`
	ElapsedSeconds float64   `json:"elapsed_seconds"`
	ToolVersion    string    `json:"tool_version"`
	GeneratedAt    time.Time `json:"generated_at"`
}

// FullReport is the top-level report structure.
type FullReport struct {
	Meta  ScanMeta     `json:"meta"`
	Hosts []ScanResult `json:"hosts"`
}
