// Package version holds the two version strings the Rust build exposed.
package version

// Package is the release version (Rust: CARGO_PKG_VERSION). It is fixed per
// release: openapi.json info.version and the release process read it.
const Package = "1.1.11"

// Version is the build version shown by --version, in logs and by
// /api/version (Rust: config::VERSION). Dev builds override it with
// -ldflags "-X github.com/coollabsio/sentinel/internal/version.Version=...",
// the Dockerfile's VERSION build arg. Use String, not Version, to read it.
var Version = Package

// String returns Version, or Package when the override is empty, as the Rust
// build ignored an empty SENTINEL_BUILD_VERSION.
func String() string {
	if Version == "" {
		return Package
	}
	return Version
}
