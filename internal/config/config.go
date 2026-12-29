// Package config loads Sentinel's environment-variable configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/coollabsio/sentinel/internal/version"
)

var (
	ErrMissingToken                  = errors.New("TOKEN environment variable is required")
	ErrMissingEndpoint               = errors.New("PUSH_ENDPOINT environment variable is required")
	ErrInvalidEndpoint               = errors.New("PUSH_ENDPOINT must be a valid HTTP or HTTPS URL")
	ErrInvalidPort                   = errors.New("PORT must be an integer between 1 and 65535")
	ErrInvalidBindAddress            = errors.New("BIND_ADDRESS must be an IPv4 or IPv6 address")
	ErrInvalidExcludedUserAgents     = errors.New("invalid TRAFFIC_EXCLUDE_USER_AGENTS: must be a JSON array of strings")
	ErrInvalidIPMode                 = errors.New("invalid TRAFFIC_IP_MODE: must be full, anonymized, or off")
	ErrMissingFluxCaPath             = errors.New("FLUX_CA_PATH environment variable is required when CONTROL_PLANE_ENABLED is true")
	ErrInvalidFluxTrustBundleVersion = errors.New("FLUX_TRUST_BUNDLE_VERSION must be a positive integer")
)

// NotPositiveError reports an env var that must hold a positive integer.
type NotPositiveError struct{ Key string }

func (e *NotPositiveError) Error() string { return fmt.Sprintf("%s must be a positive integer", e.Key) }

// InvalidBoolError reports an env var that must hold a boolean.
type InvalidBoolError struct{ Key string }

func (e *InvalidBoolError) Error() string {
	return fmt.Sprintf("invalid %s: must be true or false", e.Key)
}

type ControlTLSConfig struct {
	CaPath             string
	TrustBundleVersion uint64
	AllowPlaintext     bool
}

// IPMode is how the traffic `ip` breakdown stores client IPs (TRAFFIC_IP_MODE).
// Unique-visitor counts always hash the full IP into an HLL sketch.
type IPMode int

const (
	// IPModeFull stores the full client IP.
	IPModeFull IPMode = iota
	// IPModeAnonymized stores only the network (IPv4 /24, IPv6 /48) as CIDR text.
	IPModeAnonymized
	// IPModeOff drops the `ip` dimension.
	IPModeOff
)

func (m IPMode) String() string {
	switch m {
	case IPModeAnonymized:
		return "Anonymized"
	case IPModeOff:
		return "Off"
	default:
		return "Full"
	}
}

// TrafficSettings configures the traffic-analytics subsystem, inert unless
// Enabled (TRAFFIC_ENABLED).
type TrafficSettings struct {
	Enabled          bool
	AccessLogPath    string
	ProxyType        string
	TopN             uint32
	IPMode           IPMode
	SampleThreshold  uint32
	Retention1mHours uint32
	Retention1hDays  uint32
	Retention1dDays  uint32
	AnalyticsFile    string
	GeoipEnabled     bool
	// GeoipDbURL overrides the GeoIP source URL; "" keeps the default chain.
	GeoipDbURL string
	// GeoipMaxmindKey is "" when unset.
	GeoipMaxmindKey     string
	GeoipMaxmindEdition string
	GeoipRefreshDays    uint32

	// ExcludedUserAgents contains lowercased literal substrings.
	ExcludedUserAgents []string
}

// LogArchiveSettings configures the container log archive (LOG_ARCHIVE_*),
// off unless Coolify turns it on.
type LogArchiveSettings struct {
	Enabled       bool
	Dir           string
	MaxFileMB     uint64
	MaxTotalMB    uint64
	RetentionDays uint32
}

type Config struct {
	Version             string
	Debug               bool
	ControlPlaneEnabled bool
	// ControlTLS is set exactly when ControlPlaneEnabled.
	ControlTLS          *ControlTLSConfig
	RefreshRateSeconds  uint64
	PushIntervalSeconds uint64
	PushPath            string
	// PushURL is set ("" otherwise) exactly when push is enabled (PUSH_ENABLED,
	// default true). With push off Coolify pulls /api/push-payload over SSH.
	PushURL string
	Token   string
	// Endpoint is PUSH_ENDPOINT without trailing slashes, "" when unset.
	Endpoint string
	// PushEndpointCaPath is a PEM file of extra CAs trusted for PUSH_ENDPOINT,
	// "" when unset.
	PushEndpointCaPath               string
	MetricsFile                      string
	CommandJournalFile               string
	CommandRetentionDays             uint32
	CommandMaxRecords                uint32
	CollectorEnabled                 bool
	CollectorRetentionPeriodDays     uint32
	BindAddr                         netip.AddrPort
	StorageEnabled                   bool
	StorageRefreshRateSeconds        uint64
	StorageVolumesEnabled            bool
	StorageVolumesRefreshRateSeconds uint64
	HostMountPrefix                  string
	Traffic                          TrafficSettings
	LogArchive                       LogArchiveSettings
}

const pushPath = "/api/v1/sentinel/push"

// Load reads the configuration from the environment. development switches
// the default data directory to ./db and the default endpoint to
// http://localhost:8000.
func Load(development bool) (*Config, error) {
	dataDir := nonEmpty("DATA_DIR")
	if dataDir == "" {
		dataDir = "/app/db"
		if development {
			dataDir = "./db"
		}
	}
	c := &Config{
		Version:            version.String(),
		PushPath:           pushPath,
		MetricsFile:        joinPath(dataDir, "metrics.sqlite"),
		CommandJournalFile: joinPath(dataDir, "commands.sqlite"),
	}
	p := &envParser{}
	c.CommandRetentionDays = p.u32("SENTINEL_COMMAND_RETENTION_DAYS", 7)
	c.CommandMaxRecords = p.u32("SENTINEL_COMMAND_MAX_RECORDS", 100_000)
	c.Debug = p.boolean("DEBUG", false)
	c.ControlPlaneEnabled = p.boolean("CONTROL_PLANE_ENABLED", false)
	if p.err != nil {
		return nil, p.err
	}
	if c.ControlPlaneEnabled {
		caPath := nonEmpty("FLUX_CA_PATH")
		if caPath == "" {
			return nil, ErrMissingFluxCaPath
		}
		v, ok := parseUint(nonEmpty("FLUX_TRUST_BUNDLE_VERSION"), 64)
		if !ok || v == 0 {
			return nil, ErrInvalidFluxTrustBundleVersion
		}
		c.ControlTLS = &ControlTLSConfig{
			CaPath:             caPath,
			TrustBundleVersion: v,
			AllowPlaintext:     getenv("SENTINEL_DEVELOPMENT") == "true",
		}
	}
	c.CollectorEnabled = p.boolean("COLLECTOR_ENABLED", false)
	pushEnabled := p.boolean("PUSH_ENABLED", true)
	c.PushIntervalSeconds = p.positive("PUSH_INTERVAL_SECONDS", 60)
	c.RefreshRateSeconds = p.positive("COLLECTOR_REFRESH_RATE_SECONDS", 5)
	c.CollectorRetentionPeriodDays = p.u32("COLLECTOR_RETENTION_PERIOD_DAYS", 7)

	c.StorageEnabled = p.boolean("STORAGE_ENABLED", true)
	c.StorageRefreshRateSeconds = p.positive("STORAGE_REFRESH_RATE_SECONDS", 300)
	c.StorageVolumesEnabled = p.boolean("STORAGE_VOLUMES_ENABLED", true)
	c.StorageVolumesRefreshRateSeconds = p.positive("STORAGE_VOLUMES_REFRESH_RATE_SECONDS", 900)
	c.HostMountPrefix = nonEmpty("HOST_MOUNT_PREFIX")

	c.Traffic = TrafficSettings{
		Enabled:             p.boolean("TRAFFIC_ENABLED", false),
		AccessLogPath:       nonEmptyOr("TRAFFIC_ACCESS_LOG_PATH", "/data/coolify/proxy/access.log"),
		ProxyType:           nonEmptyOr("TRAFFIC_PROXY_TYPE", "auto"),
		TopN:                p.u32("TRAFFIC_TOPN", 50),
		IPMode:              p.ipMode(),
		ExcludedUserAgents:  p.excludedUserAgents(),
		SampleThreshold:     p.u32NonNeg("TRAFFIC_SAMPLE_THRESHOLD", 0),
		Retention1mHours:    p.u32("TRAFFIC_RETENTION_1M_HOURS", 48),
		Retention1hDays:     p.u32("TRAFFIC_RETENTION_1H_DAYS", 30),
		Retention1dDays:     p.u32("TRAFFIC_RETENTION_1D_DAYS", 395),
		AnalyticsFile:       joinPath(dataDir, "analytics.sqlite"),
		GeoipEnabled:        p.boolean("GEOIP_ENABLED", true),
		GeoipDbURL:          nonEmpty("GEOIP_DB_URL"),
		GeoipMaxmindKey:     nonEmpty("GEOIP_MAXMIND_LICENSE_KEY"),
		GeoipMaxmindEdition: nonEmptyOr("GEOIP_MAXMIND_EDITION", "GeoLite2-City"),
		GeoipRefreshDays:    p.u32("GEOIP_REFRESH_DAYS", 30),
	}

	c.LogArchive = LogArchiveSettings{
		Enabled:       p.boolean("LOG_ARCHIVE_ENABLED", false),
		Dir:           nonEmptyOr("LOG_ARCHIVE_DIR", joinPath(parentDir(dataDir), "container-logs")),
		MaxFileMB:     p.positive("LOG_ARCHIVE_MAX_FILE_MB", 10),
		MaxTotalMB:    p.positive("LOG_ARCHIVE_MAX_TOTAL_MB", 1024),
		RetentionDays: p.u32("LOG_ARCHIVE_RETENTION_DAYS", 7),
	}
	if p.err != nil {
		return nil, p.err
	}

	port := uint64(8888)
	if v := nonEmpty("PORT"); v != "" {
		n, ok := parseUint(v, 16)
		if !ok {
			return nil, ErrInvalidPort
		}
		port = n
	}
	if port == 0 {
		return nil, ErrInvalidPort
	}
	// Loopback by default: Coolify reaches the API only from inside the
	// container. BIND_ADDRESS=:: listens on every interface.
	bindIP := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if v := nonEmpty("BIND_ADDRESS"); v != "" {
		ip, err := netip.ParseAddr(v)
		if err != nil || ip.Zone() != "" {
			return nil, ErrInvalidBindAddress
		}
		bindIP = ip
	}
	c.BindAddr = netip.AddrPortFrom(bindIP, uint16(port))

	c.Token = nonEmpty("TOKEN")
	if c.Token == "" {
		return nil, ErrMissingToken
	}

	c.Endpoint = trimTrailingSlashes(nonEmpty("PUSH_ENDPOINT"))
	if c.Endpoint == "" && development {
		c.Endpoint = "http://localhost:8000"
	}
	if c.Endpoint != "" {
		if !validEndpoint(c.Endpoint) {
			return nil, ErrInvalidEndpoint
		}
	} else if pushEnabled || c.ControlPlaneEnabled {
		return nil, ErrMissingEndpoint
	}

	c.PushEndpointCaPath = nonEmpty("PUSH_ENDPOINT_CA_PATH")
	if c.Endpoint != "" && pushEnabled {
		c.PushURL = c.Endpoint + pushPath
	}
	return c, nil
}

// LoadForTest returns a fresh minimal valid config for tests in other packages.
func LoadForTest() *Config {
	return &Config{
		Version:                          version.String(),
		RefreshRateSeconds:               5,
		PushIntervalSeconds:              60,
		PushPath:                         pushPath,
		Token:                            "test-token",
		Endpoint:                         "http://localhost:8000",
		MetricsFile:                      ":memory:",
		CommandJournalFile:               ":memory:",
		CommandRetentionDays:             7,
		CommandMaxRecords:                100_000,
		CollectorRetentionPeriodDays:     7,
		BindAddr:                         netip.MustParseAddrPort("127.0.0.1:8888"),
		StorageRefreshRateSeconds:        300,
		StorageVolumesRefreshRateSeconds: 900,
		Traffic: TrafficSettings{
			AccessLogPath:       "/data/coolify/proxy/access.log",
			ProxyType:           "auto",
			TopN:                50,
			IPMode:              IPModeFull,
			Retention1mHours:    48,
			Retention1hDays:     30,
			Retention1dDays:     395,
			AnalyticsFile:       ":memory:",
			GeoipEnabled:        true,
			GeoipMaxmindEdition: "GeoLite2-City",
			GeoipRefreshDays:    30,
		},
		LogArchive: LogArchiveSettings{
			Dir:           "/app/db/container-logs",
			MaxFileMB:     10,
			MaxTotalMB:    1024,
			RetentionDays: 7,
		},
	}
}
