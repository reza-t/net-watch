package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBindAddr          = "127.0.0.1:8080"
	DefaultDBPath            = "./data/netwatch.db"
	DefaultLogFormat         = "text"
	DefaultLogLevel          = "info"
	DefaultScanTimeout       = 2 * time.Second
	DefaultScanInterval      = 6 * time.Hour
	DefaultAdGuardPoll       = 60 * time.Second
	DefaultAdGuardQueryLimit = 1000
	DefaultFritzBoxPoll      = 15 * time.Minute
	DefaultPCAPMaxUploadMB   = 25
	MaxScanPorts             = 128
	MaxPCAPUploadMB          = 100
)

var (
	DefaultIPv4CheckURLs = []string{"https://api4.ipify.org", "https://ipv4.icanhazip.com"}
	DefaultIPv6CheckURLs = []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"}
	DefaultScanPorts     = []int{22, 53, 80, 443, 445, 548, 3389, 5000, 8080, 8443}
)

// Config holds all NetWatch runtime settings.
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Storage  StorageConfig  `yaml:"storage"`
	Log      LogConfig      `yaml:"log"`
	Exposure ExposureConfig `yaml:"exposure"`
	AdGuard  AdGuardConfig  `yaml:"adguard"`
	FritzBox FritzBoxConfig `yaml:"fritzbox"`
	PCAP     PCAPConfig     `yaml:"pcap"`
}

// ServerConfig configures the HTTP server.
type ServerConfig struct {
	BindAddr string `yaml:"bind_addr"`
}

// StorageConfig configures SQLite persistence.
type StorageConfig struct {
	DBPath string `yaml:"db_path"`
}

// LogConfig configures structured logging.
type LogConfig struct {
	Format string `yaml:"format"`
	Level  string `yaml:"level"`
}

// ExposureConfig configures public IP detection and port auditing.
type ExposureConfig struct {
	IPv4CheckURLs        []string      `yaml:"ipv4_check_urls"`
	IPv6CheckURLs        []string      `yaml:"ipv6_check_urls"`
	ScanPorts            []int         `yaml:"scan_ports"`
	CustomPorts          []int         `yaml:"custom_ports"`
	GatewayHost          string        `yaml:"gateway_host"`
	LANSubnet            string        `yaml:"lan_subnet"`
	ScanTimeout          time.Duration `yaml:"scan_timeout"`
	ScanInterval         time.Duration `yaml:"scan_interval"`
	ExternalScannerURL   string        `yaml:"external_scanner_url"`
	ExternalScannerToken string        `yaml:"external_scanner_token"`
}

// AdGuardConfig configures AdGuard Home API polling.
type AdGuardConfig struct {
	URL                   string        `yaml:"url"`
	Username              string        `yaml:"username"`
	Password              string        `yaml:"password"`
	TLSInsecureSkipVerify bool          `yaml:"tls_insecure_skip_verify"`
	PollInterval          time.Duration `yaml:"poll_interval"`
	QueryLimit            int           `yaml:"query_limit"`
}

// FritzBoxConfig configures read-only FRITZ!Box TR-064 / UPnP auditing.
type FritzBoxConfig struct {
	URL                   string        `yaml:"url"`
	Username              string        `yaml:"username"`
	Password              string        `yaml:"password"`
	TLSInsecureSkipVerify bool          `yaml:"tls_insecure_skip_verify"`
	PollInterval          time.Duration `yaml:"poll_interval"`
}

// PCAPConfig configures packet capture upload inspection.
type PCAPConfig struct {
	MaxUploadMB int `yaml:"max_upload_mb"`
}

// Default returns a Config populated with safe defaults.
func Default() Config {
	return Config{
		Server: ServerConfig{
			BindAddr: DefaultBindAddr,
		},
		Storage: StorageConfig{
			DBPath: DefaultDBPath,
		},
		Log: LogConfig{
			Format: DefaultLogFormat,
			Level:  DefaultLogLevel,
		},
		Exposure: ExposureConfig{
			IPv4CheckURLs: append([]string(nil), DefaultIPv4CheckURLs...),
			IPv6CheckURLs: append([]string(nil), DefaultIPv6CheckURLs...),
			ScanPorts:     append([]int(nil), DefaultScanPorts...),
			ScanTimeout:   DefaultScanTimeout,
			ScanInterval:  DefaultScanInterval,
		},
		AdGuard: AdGuardConfig{
			PollInterval: DefaultAdGuardPoll,
			QueryLimit:   DefaultAdGuardQueryLimit,
		},
		FritzBox: FritzBoxConfig{
			PollInterval: DefaultFritzBoxPoll,
		},
		PCAP: PCAPConfig{
			MaxUploadMB: DefaultPCAPMaxUploadMB,
		},
	}
}

// Load loads configuration using defaults -> optional YAML -> environment variables, then validates it.
func Load() (Config, error) {
	cfg := Default()

	configPath := strings.TrimSpace(os.Getenv("CONFIG_FILE"))
	explicitConfig := configPath != ""
	if !explicitConfig {
		if _, err := os.Stat("config.yaml"); err == nil {
			configPath = "config.yaml"
		}
	}

	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			if explicitConfig || !errors.Is(err, os.ErrNotExist) {
				return Config{}, fmt.Errorf("read config file %q: %w", configPath, err)
			}
		} else {
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				return Config{}, fmt.Errorf("parse YAML config file %q: %w", configPath, err)
			}
		}
	}

	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}

	cfg.Exposure.ScanPorts = mergeDedupePorts(cfg.Exposure.ScanPorts, cfg.Exposure.CustomPorts)
	cfg.Exposure.CustomPorts = nil

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) error {
	if v, ok := lookupTrimmed("BIND_ADDR"); ok {
		cfg.Server.BindAddr = v
	}
	if v, ok := lookupTrimmed("DB_PATH"); ok {
		cfg.Storage.DBPath = v
	}
	if v, ok := lookupTrimmed("LOG_FORMAT"); ok {
		cfg.Log.Format = strings.ToLower(v)
	}
	if v, ok := lookupTrimmed("LOG_LEVEL"); ok {
		cfg.Log.Level = strings.ToLower(v)
	}
	if v, ok := lookupTrimmed("IPV4_CHECK_URLS"); ok {
		cfg.Exposure.IPv4CheckURLs = splitCSV(v)
	}
	if v, ok := lookupTrimmed("IPV6_CHECK_URLS"); ok {
		cfg.Exposure.IPv6CheckURLs = splitCSV(v)
	}
	if v, ok := lookupTrimmed("SCAN_PORTS"); ok {
		ports, err := parsePortCSV(v)
		if err != nil {
			return fmt.Errorf("invalid SCAN_PORTS: %w", err)
		}
		cfg.Exposure.ScanPorts = ports
	}
	if v, ok := lookupTrimmed("CUSTOM_PORTS"); ok {
		ports, err := parsePortCSV(v)
		if err != nil {
			return fmt.Errorf("invalid CUSTOM_PORTS: %w", err)
		}
		cfg.Exposure.CustomPorts = append(cfg.Exposure.CustomPorts, ports...)
	}
	if v, ok := os.LookupEnv("GATEWAY_HOST"); ok {
		cfg.Exposure.GatewayHost = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LAN_SUBNET"); ok {
		cfg.Exposure.LANSubnet = strings.TrimSpace(v)
	}
	if v, ok := lookupTrimmed("SCAN_TIMEOUT"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid SCAN_TIMEOUT %q: %w", v, err)
		}
		cfg.Exposure.ScanTimeout = d
	}
	if v, ok := lookupTrimmed("EXPOSURE_SCAN_INTERVAL"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid EXPOSURE_SCAN_INTERVAL %q: %w", v, err)
		}
		cfg.Exposure.ScanInterval = d
	}
	if v, ok := os.LookupEnv("EXTERNAL_SCANNER_URL"); ok {
		cfg.Exposure.ExternalScannerURL = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("EXTERNAL_SCANNER_TOKEN"); ok {
		cfg.Exposure.ExternalScannerToken = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("ADGUARD_URL"); ok {
		cfg.AdGuard.URL = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("ADGUARD_USERNAME"); ok {
		cfg.AdGuard.Username = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("ADGUARD_PASSWORD"); ok {
		cfg.AdGuard.Password = v
	}
	if v, ok := lookupTrimmed("ADGUARD_TLS_INSECURE_SKIP_VERIFY"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid ADGUARD_TLS_INSECURE_SKIP_VERIFY %q: %w", v, err)
		}
		cfg.AdGuard.TLSInsecureSkipVerify = b
	}
	if v, ok := lookupTrimmed("ADGUARD_POLL_INTERVAL"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid ADGUARD_POLL_INTERVAL %q: %w", v, err)
		}
		cfg.AdGuard.PollInterval = d
	}
	if v, ok := lookupTrimmed("ADGUARD_QUERY_LIMIT"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid ADGUARD_QUERY_LIMIT %q: %w", v, err)
		}
		cfg.AdGuard.QueryLimit = n
	}
	if v, ok := os.LookupEnv("FRITZBOX_URL"); ok {
		cfg.FritzBox.URL = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("FRITZBOX_USERNAME"); ok {
		cfg.FritzBox.Username = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("FRITZBOX_PASSWORD"); ok {
		cfg.FritzBox.Password = v
	}
	if v, ok := lookupTrimmed("FRITZBOX_TLS_INSECURE_SKIP_VERIFY"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid FRITZBOX_TLS_INSECURE_SKIP_VERIFY %q: %w", v, err)
		}
		cfg.FritzBox.TLSInsecureSkipVerify = b
	}
	if v, ok := lookupTrimmed("FRITZBOX_POLL_INTERVAL"); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid FRITZBOX_POLL_INTERVAL %q: %w", v, err)
		}
		cfg.FritzBox.PollInterval = d
	}
	if v, ok := lookupTrimmed("PCAP_MAX_UPLOAD_MB"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid PCAP_MAX_UPLOAD_MB %q: %w", v, err)
		}
		cfg.PCAP.MaxUploadMB = n
	}
	return nil
}

// Validate checks all configuration invariants.
func (c *Config) Validate() error {
	c.Server.BindAddr = strings.TrimSpace(c.Server.BindAddr)
	if _, _, err := net.SplitHostPort(c.Server.BindAddr); err != nil {
		return fmt.Errorf("invalid BIND_ADDR %q: %w", c.Server.BindAddr, err)
	}

	c.Storage.DBPath = strings.TrimSpace(c.Storage.DBPath)
	if c.Storage.DBPath == "" {
		return errors.New("DB_PATH must not be empty")
	}

	c.Log.Format = strings.ToLower(strings.TrimSpace(c.Log.Format))
	if c.Log.Format != "text" && c.Log.Format != "json" {
		return fmt.Errorf("invalid LOG_FORMAT %q: must be 'text' or 'json'", c.Log.Format)
	}

	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", c.Log.Level)
	}

	for _, u := range c.Exposure.IPv4CheckURLs {
		if err := validateHTTPURL(u); err != nil {
			return fmt.Errorf("invalid IPV4_CHECK_URLS entry %q: %w", u, err)
		}
	}
	for _, u := range c.Exposure.IPv6CheckURLs {
		if err := validateHTTPURL(u); err != nil {
			return fmt.Errorf("invalid IPV6_CHECK_URLS entry %q: %w", u, err)
		}
	}

	if len(c.Exposure.ScanPorts) == 0 {
		return errors.New("at least one port must be configured in scan_ports")
	}
	if len(c.Exposure.ScanPorts) > MaxScanPorts {
		return fmt.Errorf("too many scan ports (%d): maximum allowed is %d", len(c.Exposure.ScanPorts), MaxScanPorts)
	}
	for _, p := range c.Exposure.ScanPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %d: must be between 1 and 65535", p)
		}
	}

	if c.Exposure.GatewayHost != "" {
		if err := ValidateHost(c.Exposure.GatewayHost); err != nil {
			return fmt.Errorf("invalid GATEWAY_HOST %q: %w", c.Exposure.GatewayHost, err)
		}
	}
	if c.Exposure.LANSubnet != "" {
		if _, err := netip.ParsePrefix(c.Exposure.LANSubnet); err != nil {
			return fmt.Errorf("invalid LAN_SUBNET %q: %w", c.Exposure.LANSubnet, err)
		}
	}
	if c.Exposure.ScanTimeout <= 0 {
		return fmt.Errorf("SCAN_TIMEOUT must be positive, got %s", c.Exposure.ScanTimeout)
	}
	if c.Exposure.ScanInterval < 0 {
		return fmt.Errorf("EXPOSURE_SCAN_INTERVAL must not be negative, got %s", c.Exposure.ScanInterval)
	}
	if c.Exposure.ExternalScannerURL != "" {
		if err := validateHTTPURL(c.Exposure.ExternalScannerURL); err != nil {
			return fmt.Errorf("invalid EXTERNAL_SCANNER_URL %q: %w", c.Exposure.ExternalScannerURL, err)
		}
	}

	if c.AdGuard.URL != "" {
		if err := validateHTTPURL(c.AdGuard.URL); err != nil {
			return fmt.Errorf("invalid ADGUARD_URL %q: %w", c.AdGuard.URL, err)
		}
	}
	if c.AdGuard.PollInterval <= 0 {
		return fmt.Errorf("ADGUARD_POLL_INTERVAL must be positive, got %s", c.AdGuard.PollInterval)
	}
	if c.AdGuard.QueryLimit < 1 || c.AdGuard.QueryLimit > 10000 {
		return fmt.Errorf("ADGUARD_QUERY_LIMIT must be between 1 and 10000, got %d", c.AdGuard.QueryLimit)
	}
	if c.FritzBox.URL != "" {
		if err := validateHTTPURL(c.FritzBox.URL); err != nil {
			return fmt.Errorf("invalid FRITZBOX_URL %q: %w", c.FritzBox.URL, err)
		}
	}
	if c.FritzBox.PollInterval <= 0 {
		return fmt.Errorf("FRITZBOX_POLL_INTERVAL must be positive, got %s", c.FritzBox.PollInterval)
	}

	if c.PCAP.MaxUploadMB < 1 || c.PCAP.MaxUploadMB > MaxPCAPUploadMB {
		return fmt.Errorf("PCAP_MAX_UPLOAD_MB must be between 1 and %d, got %d", MaxPCAPUploadMB, c.PCAP.MaxUploadMB)
	}

	return nil
}

// ValidateHost checks whether a host string is a valid IPv4, IPv6, or RFC-1123 hostname.
func ValidateHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host is empty")
	}
	if len(host) > 253 {
		return errors.New("host exceeds 253 characters")
	}
	if strings.ContainsAny(host, " \t\r\n/\\:?#@[]") {
		return errors.New("host contains disallowed characters")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}

	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return errors.New("host cannot be just '.'")
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid hostname label %q", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname label %q cannot start or end with hyphen", label)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if !isAlphaNum && ch != '-' && ch != '_' {
				return fmt.Errorf("hostname label %q contains invalid character %q", label, ch)
			}
		}
	}
	return nil
}

// SafeLogAttrs returns structured logging attributes with all secrets redacted.
func (c *Config) SafeLogAttrs() []slog.Attr {
	return []slog.Attr{
		slog.String("bind_addr", c.Server.BindAddr),
		slog.String("db_path", c.Storage.DBPath),
		slog.String("log_format", c.Log.Format),
		slog.String("log_level", c.Log.Level),
		slog.Int("scan_ports_count", len(c.Exposure.ScanPorts)),
		slog.String("gateway_host", c.Exposure.GatewayHost),
		slog.String("lan_subnet", c.Exposure.LANSubnet),
		slog.String("scan_interval", c.Exposure.ScanInterval.String()),
		slog.Bool("external_scanner_configured", c.Exposure.ExternalScannerURL != ""),
		slog.Bool("external_token_configured", c.Exposure.ExternalScannerToken != ""),
		slog.String("adguard_url", RedactURL(c.AdGuard.URL)),
		slog.Bool("adguard_auth_configured", c.AdGuard.Username != "" || c.AdGuard.Password != ""),
		slog.Bool("adguard_tls_insecure_skip_verify", c.AdGuard.TLSInsecureSkipVerify),
		slog.String("adguard_poll_interval", c.AdGuard.PollInterval.String()),
		slog.String("fritzbox_url", RedactURL(c.FritzBox.URL)),
		slog.Bool("fritzbox_auth_configured", c.FritzBox.Username != "" || c.FritzBox.Password != ""),
		slog.String("fritzbox_poll_interval", c.FritzBox.PollInterval.String()),
		slog.Int("pcap_max_upload_mb", c.PCAP.MaxUploadMB),
	}
}

// SlogLevel converts Log.Level string into slog.Level.
func (c *Config) SlogLevel() slog.Level {
	switch strings.ToLower(c.Log.Level) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// RedactURL strips embedded credentials and query parameters before logging a URL.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.Redacted()
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("URL host is empty")
	}
	return nil
}

func lookupTrimmed(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePortCSV(v string) ([]int, error) {
	parts := splitCSV(v)
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", p, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func mergeDedupePorts(base, extra []int) []int {
	seen := make(map[int]bool, len(base)+len(extra))
	out := make([]int, 0, len(base)+len(extra))
	for _, p := range base {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range extra {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
