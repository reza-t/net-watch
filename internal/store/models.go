package store

import "time"

// ExposureScan represents a public & gateway port audit snapshot.
type ExposureScan struct {
	ID              int64     `json:"id"`
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at"`
	Perspective     string    `json:"perspective"`
	RunnerLabel     string    `json:"runner_label"`
	PublicIPv4      string    `json:"public_ipv4"`
	IPv4Status      string    `json:"ipv4_status"`
	IPv4Note        string    `json:"ipv4_note"`
	PublicIPv6      string    `json:"public_ipv6"`
	IPv6Status      string    `json:"ipv6_status"`
	IPv6Note        string    `json:"ipv6_note"`
	GatewayHost     string    `json:"gateway_host"`
	OpenCount       int       `json:"open_count"`
	DiffOpenedCount int       `json:"diff_opened_count"`
	DiffClosedCount int       `json:"diff_closed_count"`
	Status          string    `json:"status"`
	ErrorMessage    string    `json:"error_message,omitempty"`
}

// PortFinding represents a single TCP port check result with optional service & risk analysis.
type PortFinding struct {
	ID             int64  `json:"id"`
	ScanID         int64  `json:"scan_id"`
	TargetLabel    string `json:"target_label"`
	TargetHost     string `json:"target_host"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	State          string `json:"state"`
	LatencyMs      int64  `json:"latency_ms"`
	Note           string `json:"note,omitempty"`
	ServiceName    string `json:"service_name,omitempty"`
	ServiceVersion string `json:"service_version,omitempty"`
	Banner         string `json:"banner,omitempty"`
	TLSInfo        string `json:"tls_info,omitempty"`
	RiskLevel      string `json:"risk_level,omitempty"`
	RiskSummary    string `json:"risk_summary,omitempty"`
}

// ExposureDiff captures a port state change compared to a previous scan.
type ExposureDiff struct {
	ID             int64     `json:"id"`
	ScanID         int64     `json:"scan_id"`
	PreviousScanID int64     `json:"previous_scan_id"`
	TargetLabel    string    `json:"target_label"`
	TargetHost     string    `json:"target_host"`
	Port           int       `json:"port"`
	Protocol       string    `json:"protocol"`
	ChangeType     string    `json:"change_type"`
	PreviousState  string    `json:"previous_state"`
	CurrentState   string    `json:"current_state"`
	CreatedAt      time.Time `json:"created_at"`
}

// ExposureScanDetail bundles a scan snapshot with its findings and diffs.
type ExposureScanDetail struct {
	Scan     ExposureScan   `json:"scan"`
	Findings []PortFinding  `json:"findings"`
	Diffs    []ExposureDiff `json:"diffs"`
}

// ClientInfo stores known LAN device metadata.
type ClientInfo struct {
	ClientIP    string    `json:"client_ip"`
	Hostname    string    `json:"hostname"`
	DisplayName string    `json:"display_name"`
	Tags        []string  `json:"tags"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// TrackerRule configures domain classification and DoH bypass detection.
type TrackerRule struct {
	ID          int64     `json:"id"`
	Pattern     string    `json:"pattern"`
	MatchType   string    `json:"match_type"`
	Category    string    `json:"category"`
	IsDoHBypass bool      `json:"is_doh_bypass"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
}

// TrackerEvent stores a single normalized AdGuard DNS query observation.
type TrackerEvent struct {
	ID          int64     `json:"id"`
	DedupHash   string    `json:"-"`
	QueriedAt   time.Time `json:"queried_at"`
	ClientIP    string    `json:"client_ip"`
	ClientName  string    `json:"client_name"`
	Domain      string    `json:"domain"`
	QueryType   string    `json:"query_type"`
	Blocked     bool      `json:"blocked"`
	Reason      string    `json:"reason"`
	Status      string    `json:"status"`
	Category    string    `json:"category"`
	IsDoHBypass bool      `json:"is_doh_bypass"`
	MatchedRule string    `json:"matched_rule"`
}

// TrackerEventFilter controls tracker query filtering.
type TrackerEventFilter struct {
	ClientIP string
	Category string
	Status   string // "all", "blocked", "allowed", "doh_bypass"
	Search   string
	Since    time.Time
	Limit    int
}

// ClientStat summarizes tracker activity for one LAN client.
type ClientStat struct {
	ClientIP      string   `json:"client_ip"`
	DisplayName   string   `json:"display_name"`
	TotalQueries  int64    `json:"total_queries"`
	BlockedCount  int64    `json:"blocked_count"`
	AllowedCount  int64    `json:"allowed_count"`
	BlockRatio    float64  `json:"block_ratio"`
	DoHBypassHits int64    `json:"doh_bypass_hits"`
	TopDomains    []string `json:"top_domains"`
}

// DomainStat summarizes query counts for a single domain.
type DomainStat struct {
	Domain       string `json:"domain"`
	Category     string `json:"category"`
	IsDoHBypass  bool   `json:"is_doh_bypass"`
	TotalCount   int64  `json:"total_count"`
	BlockedCount int64  `json:"blocked_count"`
	AllowedCount int64  `json:"allowed_count"`
}

// CategoryStat summarizes query counts per rule category.
type CategoryStat struct {
	Category     string `json:"category"`
	TotalCount   int64  `json:"total_count"`
	BlockedCount int64  `json:"blocked_count"`
	AllowedCount int64  `json:"allowed_count"`
}

// TrackerSummary aggregates DNS tracker statistics for a time window.
type TrackerSummary struct {
	TotalQueries      int64          `json:"total_queries"`
	BlockedQueries    int64          `json:"blocked_queries"`
	AllowedQueries    int64          `json:"allowed_queries"`
	BlockRatio        float64        `json:"block_ratio"`
	DoHBypassCount    int64          `json:"doh_bypass_count"`
	UniqueClients     int            `json:"unique_clients"`
	Clients           []ClientStat   `json:"clients"`
	Categories        []CategoryStat `json:"categories"`
	TopQueriedDomains []DomainStat   `json:"top_queried_domains"`
	TopBlockedDomains []DomainStat   `json:"top_blocked_domains"`
}

// TimelineBucket represents a single time bucket in a per-device timeline.
type TimelineBucket struct {
	BucketStart  string `json:"bucket_start"`
	TotalCount   int64  `json:"total_count"`
	BlockedCount int64  `json:"blocked_count"`
	AllowedCount int64  `json:"allowed_count"`
	DoHCount     int64  `json:"doh_count"`
}

// PCAPInspection records metadata about an uploaded packet capture analysis.
type PCAPInspection struct {
	ID            int64     `json:"id"`
	Filename      string    `json:"filename"`
	FileFormat    string    `json:"file_format"`
	FileSizeBytes int64     `json:"file_size_bytes"`
	UploadedAt    time.Time `json:"uploaded_at"`
	PacketCount   int       `json:"packet_count"`
	CaptureStart  time.Time `json:"capture_start,omitempty"`
	CaptureEnd    time.Time `json:"capture_end,omitempty"`
	BypassCount   int       `json:"bypass_count"`
	TotalFindings int       `json:"total_findings"`
	Warnings      []string  `json:"warnings"`
}

// PCAPFinding records an aggregated DNS/DoT/TLS-SNI observation from a capture.
type PCAPFinding struct {
	ID              int64     `json:"id"`
	InspectionID    int64     `json:"inspection_id"`
	SrcIP           string    `json:"src_ip"`
	DstIP           string    `json:"dst_ip"`
	DstPort         int       `json:"dst_port"`
	Protocol        string    `json:"protocol"`
	Hostname        string    `json:"hostname"`
	FindingType     string    `json:"finding_type"`
	PacketCount     int       `json:"packet_count"`
	FirstSeen       time.Time `json:"first_seen,omitempty"`
	LastSeen        time.Time `json:"last_seen,omitempty"`
	SeenInAdGuard   bool      `json:"seen_in_adguard"`
	BypassSuspected bool      `json:"bypass_suspected"`
	BypassReason    string    `json:"bypass_reason,omitempty"`
}

// PCAPInspectionDetail bundles an inspection summary and its findings.
type PCAPInspectionDetail struct {
	Inspection PCAPInspection `json:"inspection"`
	Findings   []PCAPFinding  `json:"findings"`
}

// LANAudit summarizes a full LAN device & port audit snapshot.
type LANAudit struct {
	ID                 int64     `json:"id"`
	CIDR               string    `json:"cidr"`
	StartedAt          time.Time `json:"started_at"`
	FinishedAt         time.Time `json:"finished_at"`
	RunnerLabel        string    `json:"runner_label"`
	HostCount          int       `json:"host_count"`
	OpenPortCount      int       `json:"open_port_count"`
	HighRiskCount      int       `json:"high_risk_count"`
	UnseenAdGuardCount int       `json:"unseen_adguard_count"`
	Status             string    `json:"status"`
	ErrorMessage       string    `json:"error_message,omitempty"`
}

// LANHost represents one discovered LAN device in a LANAudit.
type LANHost struct {
	ID            int64         `json:"id"`
	AuditID       int64         `json:"audit_id"`
	IP            string        `json:"ip"`
	Hostname      string        `json:"hostname,omitempty"`
	MAC           string        `json:"mac,omitempty"`
	Vendor        string        `json:"vendor,omitempty"`
	FritzName     string        `json:"fritz_name,omitempty"`
	SeenInAdGuard bool          `json:"seen_in_adguard"`
	AdGuardLabel  string        `json:"adguard_label,omitempty"`
	QueryCount24h int64         `json:"query_count_24h"`
	DoHHits24h    int64         `json:"doh_hits_24h"`
	RiskLevel     string        `json:"risk_level"` // "critical", "high", "medium", "low", "clean"
	OpenPortCount int           `json:"open_port_count"`
	Ports         []LANHostPort `json:"ports"`
}

// LANHostPort represents an open/probed TCP port on a LAN host.
type LANHostPort struct {
	ID             int64  `json:"id"`
	HostID         int64  `json:"host_id"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	State          string `json:"state"`
	ServiceName    string `json:"service_name,omitempty"`
	ServiceVersion string `json:"service_version,omitempty"`
	Banner         string `json:"banner,omitempty"`
	TLSInfo        string `json:"tls_info,omitempty"`
	RiskLevel      string `json:"risk_level"`
	RiskSummary    string `json:"risk_summary,omitempty"`
}

// LANAuditDetail bundles a LANAudit with its hosts and open ports.
type LANAuditDetail struct {
	Audit LANAudit  `json:"audit"`
	Hosts []LANHost `json:"hosts"`
}

// FritzBoxPortMapping represents a manual or UPnP port forwarding rule on a FRITZ!Box.
type FritzBoxPortMapping struct {
	RemoteHost     string `json:"remote_host,omitempty"`
	ExternalPort   int    `json:"external_port"`
	Protocol       string `json:"protocol"`
	InternalPort   int    `json:"internal_port"`
	InternalClient string `json:"internal_client"`
	Enabled        bool   `json:"enabled"`
	Description    string `json:"description,omitempty"`
	LeaseDuration  int    `json:"lease_duration"`
	IsUPnP         bool   `json:"is_upnp"`
}

// FritzBoxHost represents a LAN host entry reported by FRITZ!Box TR-064.
type FritzBoxHost struct {
	IP            string `json:"ip"`
	MAC           string `json:"mac,omitempty"`
	HostName      string `json:"hostname,omitempty"`
	Active        bool   `json:"active"`
	InterfaceType string `json:"interface_type,omitempty"`
}

// FritzBoxSnapshot persists a point-in-time read-only audit of the FRITZ!Box router.
type FritzBoxSnapshot struct {
	ID               int64                 `json:"id"`
	SyncedAt         time.Time             `json:"synced_at"`
	ModelName        string                `json:"model_name,omitempty"`
	FirmwareVersion  string                `json:"firmware_version,omitempty"`
	ExternalIPv4     string                `json:"external_ipv4,omitempty"`
	TotalPortRules   int                   `json:"total_port_rules"`
	UPnPPortRules    int                   `json:"upnp_port_rules"`
	ActiveHostsCount int                   `json:"active_hosts_count"`
	PortMappings     []FritzBoxPortMapping `json:"port_mappings"`
	Hosts            []FritzBoxHost        `json:"hosts"`
	Status           string                `json:"status"`
	ErrorMessage     string                `json:"error_message,omitempty"`
}

// ClientActivity summarizes 24h DNS activity for a single LAN IP.
type ClientActivity struct {
	DisplayName string
	Total24h    int64
	DoHHits24h  int64
}
