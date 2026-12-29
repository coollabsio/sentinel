package config

import (
	"errors"
	"strings"
	"testing"
)

var envKeys = []string{
	"DATA_DIR", "SENTINEL_COMMAND_RETENTION_DAYS", "SENTINEL_COMMAND_MAX_RECORDS", "DEBUG",
	"CONTROL_PLANE_ENABLED", "FLUX_CA_PATH", "FLUX_TRUST_BUNDLE_VERSION", "SENTINEL_DEVELOPMENT",
	"COLLECTOR_ENABLED", "PUSH_ENABLED", "PUSH_INTERVAL_SECONDS", "COLLECTOR_REFRESH_RATE_SECONDS",
	"COLLECTOR_RETENTION_PERIOD_DAYS", "STORAGE_ENABLED", "STORAGE_REFRESH_RATE_SECONDS",
	"STORAGE_VOLUMES_ENABLED", "STORAGE_VOLUMES_REFRESH_RATE_SECONDS", "HOST_MOUNT_PREFIX",
	"TRAFFIC_ENABLED", "TRAFFIC_ACCESS_LOG_PATH", "TRAFFIC_PROXY_TYPE", "TRAFFIC_TOPN",
	"TRAFFIC_IP_MODE", "TRAFFIC_EXCLUDE_USER_AGENTS", "TRAFFIC_SAMPLE_THRESHOLD", "TRAFFIC_RETENTION_1M_HOURS",
	"TRAFFIC_RETENTION_1H_DAYS", "TRAFFIC_RETENTION_1D_DAYS", "GEOIP_ENABLED", "GEOIP_DB_URL",
	"GEOIP_MAXMIND_LICENSE_KEY", "GEOIP_MAXMIND_EDITION", "GEOIP_REFRESH_DAYS",
	"LOG_ARCHIVE_ENABLED", "LOG_ARCHIVE_DIR", "LOG_ARCHIVE_MAX_FILE_MB", "LOG_ARCHIVE_MAX_TOTAL_MB",
	"LOG_ARCHIVE_RETENTION_DAYS", "PORT", "BIND_ADDRESS", "TOKEN", "PUSH_ENDPOINT",
	"PUSH_ENDPOINT_CA_PATH",
}

// setEnv clears every variable Load reads, then sets kv pairs. t.Setenv
// restores the old values and stops the test from running in parallel.
func setEnv(t *testing.T, kv ...string) {
	t.Helper()
	for _, k := range envKeys {
		t.Setenv(k, "")
	}
	for i := 0; i < len(kv); i += 2 {
		t.Setenv(kv[i], kv[i+1])
	}
}

func mustLoad(t *testing.T, development bool) *Config {
	t.Helper()
	c, err := Load(development)
	if err != nil {
		t.Fatalf("Load(%v): %v", development, err)
	}
	return c
}

func wantErr(t *testing.T, target error) {
	t.Helper()
	if _, err := Load(false); !errors.Is(err, target) {
		t.Fatalf("Load error = %v, want %v", err, target)
	}
}

func TestLoadExcludedUserAgents(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com")
	if rules := mustLoad(t, false).Traffic.ExcludedUserAgents; len(rules) != 0 {
		t.Fatalf("default rules = %q, want none", rules)
	}

	t.Setenv("TRAFFIC_EXCLUDE_USER_AGENTS", `[" UptimeRobot/ ", "  ", "ping, Monitor"]`)
	rules := mustLoad(t, false).Traffic.ExcludedUserAgents
	if len(rules) != 2 || rules[0] != "uptimerobot/" || rules[1] != "ping, monitor" {
		t.Fatalf("rules = %q, want [uptimerobot/ ping, monitor]", rules)
	}

	for _, invalid := range []string{`"UptimeRobot"`, `["UptimeRobot", 123]`, `[null]`, `null`} {
		t.Setenv("TRAFFIC_EXCLUDE_USER_AGENTS", invalid)
		wantErr(t, ErrInvalidExcludedUserAgents)
	}
}

func wantNotPositive(t *testing.T, key string) {
	t.Helper()
	_, err := Load(false)
	var np *NotPositiveError
	if !errors.As(err, &np) || np.Key != key {
		t.Fatalf("Load error = %v, want NotPositive(%s)", err, key)
	}
}

func wantInvalidBool(t *testing.T, key string) {
	t.Helper()
	_, err := Load(false)
	var ib *InvalidBoolError
	if !errors.As(err, &ib) || ib.Key != key {
		t.Fatalf("Load error = %v, want InvalidBool(%s)", err, key)
	}
}

func eq[T comparable](t *testing.T, name string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestRequiresToken(t *testing.T) {
	setEnv(t, "TOKEN", "", "PUSH_ENDPOINT", "https://example.com")
	wantErr(t, ErrMissingToken)
}

func TestRequiresPushEndpoint(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "")
	wantErr(t, ErrMissingEndpoint)
}

func TestBuildsPushUrlAndTrimsTrailingSlash(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com///")
	c := mustLoad(t, false)
	eq(t, "Endpoint", c.Endpoint, "https://example.com")
	eq(t, "PushURL", c.PushURL, "https://example.com/api/v1/sentinel/push")
}

func TestControlPlaneDefaultsToDisabled(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "")
	c := mustLoad(t, false)
	eq(t, "ControlPlaneEnabled", c.ControlPlaneEnabled, false)
	if c.ControlTLS != nil {
		t.Errorf("ControlTLS = %+v, want nil", c.ControlTLS)
	}
}

func TestControlPlaneCanBeEnabled(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "true",
		"FLUX_CA_PATH", "/etc/coolify/sentinel-flux-ca.pem", "FLUX_TRUST_BUNDLE_VERSION", "1")
	eq(t, "ControlPlaneEnabled", mustLoad(t, false).ControlPlaneEnabled, true)
}

func TestControlPlaneRejectsInvalidBoolean(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "enabled")
	wantInvalidBool(t, "CONTROL_PLANE_ENABLED")
}

func TestTestConfigDisablesControlPlane(t *testing.T) {
	eq(t, "ControlPlaneEnabled", LoadForTest().ControlPlaneEnabled, false)
}

func TestRejectsNonHttpEndpoint(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "ftp://example.com")
	wantErr(t, ErrInvalidEndpoint)
}

func TestRejectsEndpointWithUserinfoQueryOrFragment(t *testing.T) {
	for _, bad := range []string{
		"https://u:p@example.com",
		"https://example.com?a=1",
		"https://example.com#f",
		"https://u:p@example.com/some/path",
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", bad)
		wantErr(t, ErrInvalidEndpoint)
	}
}

func TestAcceptsAtSignInPathQueryOrFragmentFreeUrls(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com/path/@handle")
	mustLoad(t, false)
}

func TestRejectsZeroAndNegativeIntervals(t *testing.T) {
	for _, key := range []string{
		"PUSH_INTERVAL_SECONDS",
		"COLLECTOR_REFRESH_RATE_SECONDS",
		"COLLECTOR_RETENTION_PERIOD_DAYS",
		"STORAGE_REFRESH_RATE_SECONDS",
		"STORAGE_VOLUMES_REFRESH_RATE_SECONDS",
	} {
		for _, v := range []string{"0", "-1"} {
			setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", key, v)
			wantNotPositive(t, key)
		}
	}
}

func TestRejectsRetentionPeriodAboveU32Max(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com",
		"COLLECTOR_RETENTION_PERIOD_DAYS", "4294967296")
	wantNotPositive(t, "COLLECTOR_RETENTION_PERIOD_DAYS")
}

func TestRejectsEndpointWithoutAHost(t *testing.T) {
	for _, bad := range []string{"http://:443", "https://:8443/path"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", bad)
		wantErr(t, ErrInvalidEndpoint)
	}
}

func TestRejectsMalformedHttpEndpointsLikeGo(t *testing.T) {
	for _, bad := range []string{
		"https://example .com",
		"https://example.com:abc",
		"https://[::1",
		"https://exa%mple.com",
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", bad)
		wantErr(t, ErrInvalidEndpoint)
	}
}

func TestRejectsOutOfRangePort(t *testing.T) {
	for _, bad := range []string{"0", "65536", "abc"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "PORT", bad)
		wantErr(t, ErrInvalidPort)
	}
}

func TestDefaultsMatchGoImplementation(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com")
	c := mustLoad(t, false)
	eq(t, "RefreshRateSeconds", c.RefreshRateSeconds, 5)
	eq(t, "PushURL", c.PushURL, "https://example.com/api/v1/sentinel/push")
	eq(t, "PushIntervalSeconds", c.PushIntervalSeconds, 60)
	eq(t, "CollectorRetentionPeriodDays", c.CollectorRetentionPeriodDays, 7)
	eq(t, "CollectorEnabled", c.CollectorEnabled, false)
	eq(t, "Debug", c.Debug, false)
	eq(t, "BindAddr", c.BindAddr.String(), "127.0.0.1:8888")
	eq(t, "MetricsFile", c.MetricsFile, "/app/db/metrics.sqlite")
	eq(t, "CommandJournalFile", c.CommandJournalFile, "/app/db/commands.sqlite")
	eq(t, "CommandRetentionDays", c.CommandRetentionDays, 7)
	eq(t, "CommandMaxRecords", c.CommandMaxRecords, 100_000)
	eq(t, "StorageEnabled", c.StorageEnabled, true)
	eq(t, "StorageRefreshRateSeconds", c.StorageRefreshRateSeconds, 300)
	eq(t, "StorageVolumesEnabled", c.StorageVolumesEnabled, true)
	eq(t, "StorageVolumesRefreshRateSeconds", c.StorageVolumesRefreshRateSeconds, 900)
	eq(t, "HostMountPrefix", c.HostMountPrefix, "")
	eq(t, "PushPath", c.PushPath, "/api/v1/sentinel/push")
	eq(t, "PushEndpointCaPath", c.PushEndpointCaPath, "")
}

func TestPushCanBeDisabledForControlOnlyHosts(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "PUSH_ENABLED", "false")
	c := mustLoad(t, false)
	eq(t, "PushURL", c.PushURL, "")
	eq(t, "Endpoint", c.Endpoint, "https://example.com")
}

func TestPullModeNeedsNoPushEndpoint(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "", "PUSH_ENABLED", "false", "CONTROL_PLANE_ENABLED", "")
	c := mustLoad(t, false)
	eq(t, "Endpoint", c.Endpoint, "")
	eq(t, "PushURL", c.PushURL, "")
}

func TestPullModeStillValidatesASetPushEndpoint(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "ftp://example.com", "PUSH_ENABLED", "false")
	wantErr(t, ErrInvalidEndpoint)
}

func TestEnabledPushRequiresPushEndpoint(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "", "PUSH_ENABLED", "true")
	wantErr(t, ErrMissingEndpoint)
}

func TestControlPlaneRequiresPushEndpointWithPushDisabled(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "", "PUSH_ENABLED", "false",
		"CONTROL_PLANE_ENABLED", "true", "FLUX_CA_PATH", "/tmp/ca.pem", "FLUX_TRUST_BUNDLE_VERSION", "1")
	wantErr(t, ErrMissingEndpoint)
}

func TestDevelopmentUsesLocalDbPath(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "")
	c := mustLoad(t, true)
	eq(t, "Endpoint", c.Endpoint, "http://localhost:8000")
	eq(t, "PushURL", c.PushURL, "http://localhost:8000/api/v1/sentinel/push")
	eq(t, "MetricsFile", c.MetricsFile, "./db/metrics.sqlite")
	eq(t, "AnalyticsFile", c.Traffic.AnalyticsFile, "./db/analytics.sqlite")
}

func TestTrafficDefaults(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com")
	tr := mustLoad(t, false).Traffic
	eq(t, "Enabled", tr.Enabled, false)
	eq(t, "ProxyType", tr.ProxyType, "auto")
	eq(t, "TopN", tr.TopN, 50)
	eq(t, "IPMode", tr.IPMode, IPModeFull)
	eq(t, "SampleThreshold", tr.SampleThreshold, 0)
	eq(t, "Retention1mHours", tr.Retention1mHours, 48)
	eq(t, "Retention1hDays", tr.Retention1hDays, 30)
	eq(t, "Retention1dDays", tr.Retention1dDays, 395)
	eq(t, "GeoipRefreshDays", tr.GeoipRefreshDays, 30)
	eq(t, "GeoipEnabled", tr.GeoipEnabled, true)
	eq(t, "GeoipDbURL", tr.GeoipDbURL, "")
	eq(t, "GeoipMaxmindKey", tr.GeoipMaxmindKey, "")
	eq(t, "GeoipMaxmindEdition", tr.GeoipMaxmindEdition, "GeoLite2-City")
	eq(t, "AnalyticsFile", tr.AnalyticsFile, "/app/db/analytics.sqlite")
	eq(t, "AccessLogPath", tr.AccessLogPath, "/data/coolify/proxy/access.log")
}

func TestTrafficReadsEnv(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com",
		"TRAFFIC_ENABLED", "true", "TRAFFIC_TOPN", "200", "TRAFFIC_SAMPLE_THRESHOLD", "1000",
		"GEOIP_MAXMIND_LICENSE_KEY", "abc123", "GEOIP_DB_URL", "https://cdn.example/geo.mmdb.gz",
		"GEOIP_REFRESH_DAYS", "3")
	tr := mustLoad(t, false).Traffic
	eq(t, "Enabled", tr.Enabled, true)
	eq(t, "TopN", tr.TopN, 200)
	eq(t, "SampleThreshold", tr.SampleThreshold, 1000)
	eq(t, "GeoipMaxmindKey", tr.GeoipMaxmindKey, "abc123")
	eq(t, "GeoipDbURL", tr.GeoipDbURL, "https://cdn.example/geo.mmdb.gz")
	eq(t, "GeoipRefreshDays", tr.GeoipRefreshDays, 3)
}

func TestTrafficRejectsZeroTopnAndRetention(t *testing.T) {
	for _, key := range []string{
		"TRAFFIC_TOPN",
		"TRAFFIC_RETENTION_1M_HOURS",
		"TRAFFIC_RETENTION_1H_DAYS",
		"TRAFFIC_RETENTION_1D_DAYS",
		"GEOIP_REFRESH_DAYS",
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", key, "0")
		wantNotPositive(t, key)
	}
}

func TestControlPlaneRequiresAPrivateCaBundleConfiguration(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "true")
	wantErr(t, ErrMissingFluxCaPath)
}

func TestControlPlaneRequiresAPositivePrivateCaBundleVersion(t *testing.T) {
	for _, v := range []string{"0", "", "-1", "abc"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "true",
			"FLUX_CA_PATH", "/etc/coolify/sentinel-flux-ca.pem", "FLUX_TRUST_BUNDLE_VERSION", v)
		wantErr(t, ErrInvalidFluxTrustBundleVersion)
	}
}

func TestControlPlaneConfigurationAllowsPlaintextOnlyForExplicitDevelopment(t *testing.T) {
	for _, dev := range []string{"true", "1", ""} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "CONTROL_PLANE_ENABLED", "true",
			"FLUX_CA_PATH", "/etc/coolify/sentinel-flux-ca.pem", "FLUX_TRUST_BUNDLE_VERSION", "1",
			"SENTINEL_DEVELOPMENT", dev)
		tls := mustLoad(t, false).ControlTLS
		if tls == nil {
			t.Fatal("ControlTLS is nil")
		}
		eq(t, "CaPath", tls.CaPath, "/etc/coolify/sentinel-flux-ca.pem")
		eq(t, "TrustBundleVersion", tls.TrustBundleVersion, 1)
		eq(t, "AllowPlaintext with SENTINEL_DEVELOPMENT="+dev, tls.AllowPlaintext, dev == "true")
	}
}

func TestTrafficIpModeReadsEnvAndRejectsUnknownValues(t *testing.T) {
	for value, want := range map[string]IPMode{
		"full":       IPModeFull,
		"anonymized": IPModeAnonymized,
		"off":        IPModeOff,
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "TRAFFIC_IP_MODE", value)
		eq(t, "IPMode", mustLoad(t, false).Traffic.IPMode, want)
	}
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "TRAFFIC_IP_MODE", "hashed")
	wantErr(t, ErrInvalidIPMode)
}

func TestLogArchiveDefaultsNextToTheMetricsDb(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com")
	a := mustLoad(t, false).LogArchive
	eq(t, "Enabled", a.Enabled, false)
	eq(t, "Dir", a.Dir, "/app/db/container-logs")
	eq(t, "MaxFileMB", a.MaxFileMB, 10)
	eq(t, "MaxTotalMB", a.MaxTotalMB, 1024)
	eq(t, "RetentionDays", a.RetentionDays, 7)
	eq(t, "development Dir", mustLoad(t, true).LogArchive.Dir, "./db/container-logs")
}

func TestLogArchiveReadsOverrides(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com",
		"LOG_ARCHIVE_ENABLED", "true", "LOG_ARCHIVE_DIR", "/tmp/archive",
		"LOG_ARCHIVE_MAX_FILE_MB", "5", "LOG_ARCHIVE_MAX_TOTAL_MB", "200",
		"LOG_ARCHIVE_RETENTION_DAYS", "3")
	a := mustLoad(t, false).LogArchive
	eq(t, "Enabled", a.Enabled, true)
	eq(t, "Dir", a.Dir, "/tmp/archive")
	eq(t, "MaxFileMB", a.MaxFileMB, 5)
	eq(t, "MaxTotalMB", a.MaxTotalMB, 200)
	eq(t, "RetentionDays", a.RetentionDays, 3)
}

func TestLogArchiveRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"LOG_ARCHIVE_MAX_FILE_MB", "0"},
		{"LOG_ARCHIVE_MAX_TOTAL_MB", "-1"},
		{"LOG_ARCHIVE_RETENTION_DAYS", "0"},
		{"LOG_ARCHIVE_RETENTION_DAYS", "4294967296"},
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", tc.key, tc.value)
		wantNotPositive(t, tc.key)
	}
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "https://example.com", "LOG_ARCHIVE_ENABLED", "maybe")
	wantInvalidBool(t, "LOG_ARCHIVE_ENABLED")
}

func TestDataDirOverridesTheDatabaseDirectory(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "DATA_DIR", "/data/coolify/sentinel")
	for _, development := range []bool{false, true} {
		c := mustLoad(t, development)
		eq(t, "MetricsFile", c.MetricsFile, "/data/coolify/sentinel/metrics.sqlite")
		eq(t, "CommandJournalFile", c.CommandJournalFile, "/data/coolify/sentinel/commands.sqlite")
		eq(t, "AnalyticsFile", c.Traffic.AnalyticsFile, "/data/coolify/sentinel/analytics.sqlite")
		eq(t, "LogArchive.Dir", c.LogArchive.Dir, "/data/coolify/sentinel/container-logs")
	}
}

// The cases below pin edge behavior that was checked against the Rust loader
// (std integer, IpAddr and Path parsing, and the WHATWG `url` crate).

func TestErrorMessages(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ErrMissingToken, "TOKEN environment variable is required"},
		{ErrMissingEndpoint, "PUSH_ENDPOINT environment variable is required"},
		{ErrInvalidEndpoint, "PUSH_ENDPOINT must be a valid HTTP or HTTPS URL"},
		{ErrInvalidPort, "PORT must be an integer between 1 and 65535"},
		{ErrInvalidBindAddress, "BIND_ADDRESS must be an IPv4 or IPv6 address"},
		{&NotPositiveError{Key: "TRAFFIC_TOPN"}, "TRAFFIC_TOPN must be a positive integer"},
		{&InvalidBoolError{Key: "DEBUG"}, "invalid DEBUG: must be true or false"},
		{ErrInvalidIPMode, "invalid TRAFFIC_IP_MODE: must be full, anonymized, or off"},
		{ErrMissingFluxCaPath, "FLUX_CA_PATH environment variable is required when CONTROL_PLANE_ENABLED is true"},
		{ErrInvalidFluxTrustBundleVersion, "FLUX_TRUST_BUNDLE_VERSION must be a positive integer"},
	} {
		eq(t, "message", tc.err.Error(), tc.want)
	}
}

func TestFirstErrorWinsInRustOrder(t *testing.T) {
	setEnv(t, "TOKEN", "", "PUSH_ENDPOINT", "ftp://x", "PORT", "0", "TRAFFIC_TOPN", "0", "DEBUG", "x")
	wantInvalidBool(t, "DEBUG")
	setEnv(t, "TOKEN", "", "PUSH_ENDPOINT", "ftp://x", "PORT", "0", "TRAFFIC_TOPN", "0")
	wantNotPositive(t, "TRAFFIC_TOPN")
	setEnv(t, "TOKEN", "", "PUSH_ENDPOINT", "ftp://x", "PORT", "0")
	wantErr(t, ErrInvalidPort)
	setEnv(t, "TOKEN", "", "PUSH_ENDPOINT", "ftp://x")
	wantErr(t, ErrMissingToken)
}

func TestBooleanSpellings(t *testing.T) {
	for _, v := range []string{"1", "t", "T", "true", "TRUE", "True"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "DEBUG", v)
		eq(t, "DEBUG="+v, mustLoad(t, false).Debug, true)
	}
	for _, v := range []string{"0", "f", "F", "false", "FALSE", "False"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "STORAGE_ENABLED", v)
		eq(t, "STORAGE_ENABLED="+v, mustLoad(t, false).StorageEnabled, false)
	}
	for _, v := range []string{"yes", "tRUE", " true", "on"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "DEBUG", v)
		wantInvalidBool(t, "DEBUG")
	}
}

func TestPortAndBindAddress(t *testing.T) {
	for _, tc := range []struct{ port, bind, want string }{
		{"+80", "", "127.0.0.1:80"},
		{"08080", "::", "[::]:8080"},
		{"65535", "0.0.0.0", "0.0.0.0:65535"},
		{"", "::ffff:1.2.3.4", "[::ffff:1.2.3.4]:8888"},
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "PORT", tc.port, "BIND_ADDRESS", tc.bind)
		eq(t, "BindAddr", mustLoad(t, false).BindAddr.String(), tc.want)
	}
	for _, bad := range []string{"-1", "+", " 80", "0x50"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "PORT", bad)
		wantErr(t, ErrInvalidPort)
	}
	for _, bad := range []string{"fe80::1%eth0", "[::1]", "01.2.3.4", "1.2.3", "localhost"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "BIND_ADDRESS", bad)
		wantErr(t, ErrInvalidBindAddress)
	}
}

func TestPositiveIntegerParsing(t *testing.T) {
	setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "PUSH_INTERVAL_SECONDS", "+9223372036854775807",
		"TRAFFIC_SAMPLE_THRESHOLD", "4294967295")
	c := mustLoad(t, false)
	eq(t, "PushIntervalSeconds", c.PushIntervalSeconds, 9223372036854775807)
	eq(t, "SampleThreshold", c.Traffic.SampleThreshold, 4294967295)
	for _, bad := range []string{"9223372036854775808", " 1", "1_000", "0x10"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "PUSH_INTERVAL_SECONDS", bad)
		wantNotPositive(t, "PUSH_INTERVAL_SECONDS")
	}
	for _, bad := range []string{"-1", "4294967296"} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "TRAFFIC_SAMPLE_THRESHOLD", bad)
		wantNotPositive(t, "TRAFFIC_SAMPLE_THRESHOLD")
	}
}

func TestDataDirPathsAreNotCleaned(t *testing.T) {
	for _, tc := range []struct{ dir, metrics, logs string }{
		{"/data/", "/data/metrics.sqlite", "/data/container-logs"},
		{"/data//", "/data//metrics.sqlite", "/data/container-logs"},
		{"/", "/metrics.sqlite", "/container-logs"},
		{".", "./metrics.sqlite", "./container-logs"},
		{"/.", "/./metrics.sqlite", "/container-logs"},
		{"a/./", "a/./metrics.sqlite", "a/container-logs"},
		{"a/..", "a/../metrics.sqlite", "a/../container-logs"},
		{"db", "db/metrics.sqlite", "db/container-logs"},
	} {
		setEnv(t, "TOKEN", "t", "PUSH_ENDPOINT", "http://x", "DATA_DIR", tc.dir)
		c := mustLoad(t, false)
		eq(t, "MetricsFile for "+tc.dir, c.MetricsFile, tc.metrics)
		eq(t, "LogArchive.Dir for "+tc.dir, c.LogArchive.Dir, tc.logs)
	}
}

func TestLoadForTestIsAFreshValidConfig(t *testing.T) {
	a := LoadForTest()
	a.Traffic.TopN = 1
	b := LoadForTest()
	eq(t, "TopN", b.Traffic.TopN, 50)
	eq(t, "Token", b.Token, "test-token")
	eq(t, "BindAddr", b.BindAddr.String(), "127.0.0.1:8888")
	eq(t, "LogArchive.Dir", b.LogArchive.Dir, "/app/db/container-logs")
	eq(t, "Version", b.Version != "", true)
}

// Expected values come from the Rust validate_endpoint (url 2.5.9).
func TestValidEndpointMatchesRustUrlCrate(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		want     bool
	}{
		{"https://example.com", true},
		{"https://example.com///", true},
		{"http://x", true},
		{"ftp://example.com", false},
		{"https://u:p@example.com", false},
		{"https://example.com?a=1", false},
		{"https://example.com#f", false},
		{"https://u:p@example.com/some/path", false},
		{"https://example.com/path/@handle", true},
		{"http://:443", false},
		{"https://:8443/path", false},
		{"https://example .com", false},
		{"https://example.com:abc", false},
		{"https://[::1", false},
		{"https://exa%mple.com", false},
		{"https://example.com?", false},
		{"https://example.com#", false},
		{"https://@example.com", true},
		{"https://:@example.com", true},
		{"https://u@example.com", false},
		{"https://:p@example.com", false},
		{"https://example.com:65535", true},
		{"https://example.com:65536", false},
		{"https://example.com:99999", false},
		{"https://example.com:", true},
		{"https://example.com:0", true},
		{"https://example.com:+80", false},
		{"HTTPS://EXAMPLE.COM", true},
		{"https:example.com", true},
		{"https:/example.com", true},
		{"https:///example.com", true},
		{"https:\\\\example.com", true},
		{"https://example.com\\path", true},
		{" https://example.com", true},
		{"https://example.com ", true},
		{"https://exa\tmple.com", true},
		{"https://[::1]:8000", true},
		{"https://[::1]", true},
		{"https://[fe80::1%25eth0]", false},
		{"http://10.0.0.1:8000/", true},
		{"http://0x7f.1", true},
		{"http://exa_mple.com", true},
		{"http://ex%41mple.com", true},
		{"http://example.com/a%zz", true},
		{"http://example.com/a b", true},
		{"http://münchen.de", true},
		{"http://xn--mnchen-3ya.de", true},
		{"http://localhost:8000", true},
		{"http://a..b", true},
		{"http://.", true},
		{"http://example.com./", true},
		{"http://[1.2.3.4]", false},
		{"http://1.2.3.256", false},
		{"http://exa<mple.com", false},
		{"http://exa^mple.com", false},
		{"http://exa|mple.com", false},
		{"http://example.com/?", false},
		{"https://example.com/path?#", false},
		{"https://example.com/p#?", false},
		{"https://user:@example.com", false},
		{"http://%", false},
		{"http://%41", true},
		{"http://a:b@c:d@e", false},
		{"http://0xffffffffffffffffffff", false},
		{"http://1.2.3.0xffffffffffffffffff", false},
		{"http://99999999999999999999999", false},
		{"http://a.0x", false},
		{"http://a.0x.", false},
		{"http://a.08", false},
		{"http://a.07", false},
		{"http://0x7f.0.0.1", true},
		{"http://127.1", true},
		{"http://127.0.0.1.", true},
		{"http://127.0.0.1..", true},
		{"http://1.2.3.4.5", false},
		{"http://4294967295", true},
		{"http://4294967296", false},
		{"http://0xG", true},
		{"http://a.0xG", true},
		{"http://foo.1a", true},
		{"http://foo.09", false},
		{"http://::@example.com", false},
		{"http://:::@example.com", false},
		{"http://u:@example.com", false},
		{"http://@@example.com", false},
		{"http://a@b@example.com", false},
		{"http://example.com:8000:", false},
		{"http://example.com:80a", false},
		{"http://[::1]x", false},
		{"http://[::1]:", true},
		{"http://[::ffff:1.2.3.4]", true},
		{"http://[1:2:3:4:5:6:7:8:9]", false},
		{"http://example.com%2F", false},
		{"http://example%2ecom", true},
		{"http://example.com%3A80", false},
		{"http://%7F", false},
		{"http://ex%00ample.com", false},
		{"http://例え.jp", true},
		{"http://example.com\t", true},
		{"\thttp://example.com", true},
		{"http:\\\\\\\\example.com\\\\path", true},
		{"http:example.com:8080", true},
		{"HtTp://Example.com", true},
		{"http://example.com/%", true},
		{"http://example.com/path#", false},
	} {
		eq(t, "validEndpoint("+tc.endpoint+")", validEndpoint(strings.TrimRight(tc.endpoint, "/")), tc.want)
	}
}

// TestDomainToASCIIMatchesRustUrlCrate: each want is the host_str() the Rust
// url crate 2.5.9 (idna 1.1.0, idna_adapter 1.2.2) printed for
// Url::parse("http://<host>/"); "" means the parse failed.
func TestDomainToASCIIMatchesRustUrlCrate(t *testing.T) {
	for _, tc := range []struct{ host, want string }{
		{"xn--", ""},
		{"xn--a", ""},
		{"xn--a.com", ""},
		{"xn---", ""},
		{"xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"XN--MNCHEN-3YA.DE", "xn--mnchen-3ya.de"},
		{"xn--mnchen-3yb.de", "xn--mnchen-3yb.de"},
		{"xn--Mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"xn--abc-.com", ""},
		{"xn--zz", ""},
		{"xn--ls8h.la", "xn--ls8h.la"},
		{"xn--example.com", ""},
		{"xn--a-ecp.ru", ""},
		{"xn--55qx5d.xn--tckwe", "xn--55qx5d.xn--tckwe"},
		{"xn--1ug.com", ""},
		{"xn--ab--c.com", ""},
		{"ab--c.com", "ab--c.com"},
		{"-abc.com", "-abc.com"},
		{"abc-.com", "abc-.com"},
		{"a\u200db.com", ""},
		{"a\u200cb.com", ""},
		{"\U0001F4A9.la", "xn--ls8h.la"},
		{"\u00df.de", "xn--zca.de"},
		{"\u03c2.gr", "xn--3xa.gr"},
		{"\uff25\uff38\uff21\uff2d\uff30\uff2c\uff25.com", "example.com"},
		{"example\u3002com", "example.com"},
		{"a\uff3fb.com", "a_b.com"},
		{"\ufb01.com", "fi.com"},
		{"a\u007f", ""},
		{"caf\u00e9.fr", "xn--caf-dma.fr"},
		{"ab.com", "ab.com"},
		{"a<b.com", ""},
		{"a%C3%A9.com", "xn--a-bga.com"},
		{"a%E2%80%8D.com", ""},
		{"a%ff.com", ""},
		{"%C3%28.com", ""},
		{"xn--%61.com", ""},
		{"\u200bx.com", "x.com"},
		{"x\u00ady.com", "xy.com"},
		{"\ufffd.com", ""},
		{"\ue000.com", ""},
		{"\u0378.com", ""},
		{"\u05d01.com", "xn--1-zhc.com"},
		{"1\u05d0.com", ""},
		{"\u05d0b.com", ""},
		{"a.\u05d0\u05d1", "a.xn--4dbc"},
		{"\u0300a.com", ""},
		{"\u0627\u0660\u06f0.com", ""},
		{"\uff41\uff1cb.com", ""},
		{"xn--.com", ""},
		{"XN--", ""},
		{"0x7f.1", "127.0.0.1"},
		{"\u200b.com", ".com"},
		{"x\u00adn--.com", ""},
		{"ｘｎ－－.com", ""},
		{"xn--｡com", ""},
		{"⒈com", ""},
		{"xn--⒈com", ""},
	} {
		got, ok := DomainToASCII(percentDecode(tc.host))
		if !ok {
			got = ""
		}
		eq(t, "DomainToASCII("+tc.host+")", got, tc.want)
		eq(t, "validEndpoint(http://"+tc.host+")", validEndpoint("http://"+tc.host), tc.want != "")
	}
}
