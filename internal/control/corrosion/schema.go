package corrosion

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
)

const schema = "CREATE TABLE IF NOT EXISTS workload_endpoints (workload_id TEXT NOT NULL, namespace TEXT NOT NULL, owner_node_ip TEXT NOT NULL, container_ip TEXT NOT NULL, state TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (namespace, workload_id, owner_node_ip, container_ip));\nCREATE TABLE IF NOT EXISTS ingress_routes (host TEXT NOT NULL PRIMARY KEY, workload_id TEXT NOT NULL DEFAULT '', namespace TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS ingress_http_routes (host TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', workload_id TEXT NOT NULL DEFAULT '', namespace TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 0, redirect_host TEXT NOT NULL DEFAULT '', http_only INTEGER NOT NULL DEFAULT 0, allow_http INTEGER NOT NULL DEFAULT 0, temporary_redirect INTEGER NOT NULL DEFAULT 0, noindex INTEGER NOT NULL DEFAULT 0, strip_path INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (host, path));\nCREATE TABLE IF NOT EXISTS ingress_route_options (host TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', options TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (host, path));\nCREATE TABLE IF NOT EXISTS workload_names (namespace TEXT NOT NULL, name TEXT NOT NULL, workload_id TEXT NOT NULL DEFAULT '', revision INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (namespace, name));\nCREATE TABLE IF NOT EXISTS tls_certificates (host TEXT NOT NULL PRIMARY KEY, certificate_pem TEXT NOT NULL DEFAULT '', key_sealed TEXT NOT NULL DEFAULT '', not_after INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', next_attempt_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS acme_challenges (token TEXT NOT NULL PRIMARY KEY, host TEXT NOT NULL DEFAULT '', key_authorization TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL DEFAULT 0);\nCREATE TABLE IF NOT EXISTS acme_accounts (directory_url TEXT NOT NULL PRIMARY KEY, credentials_sealed TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0);\n"

// Schema is the Corrosion schema that Sentinel installs on every cluster Node.
func Schema() string { return schema }

// EnsureSchema brings the installed schema file under root up to date. On
// the host (root "/") a changed file is applied with `corrosion reload`,
// which creates new tables without a restart; a restart is the fallback.
// It reports whether the schema changed.
func EnsureSchema(root string) (bool, error) {
	path := filepath.Join(root, "etc/corrosion/schemas/coolify.sql")
	if current, err := os.ReadFile(path); err == nil && string(current) == schema {
		return false, nil
	}
	if err := host.AtomicWrite(path, []byte(schema), 0o644); err != nil {
		return false, err
	}
	if filepath.Clean(root) != "/" {
		return true, nil
	}
	if err := host.Run(
		exec.Command("/usr/local/bin/corrosion", "reload", "--config", "/etc/corrosion/config.toml"),
		"Corrosion could not reload its schema.",
	); err != nil {
		slog.Warn("Corrosion could not reload its schema; restarting it", "error", err)
		if err := host.Run(
			exec.Command("systemctl", "restart", "corrosion.service"),
			"Corrosion could not restart to apply its schema.",
		); err != nil {
			return false, err
		}
	}
	owner, err := os.ReadFile(filepath.Join(root, OwnerFile))
	if err != nil || !utf8.Valid(owner) {
		return false, errors.New("The Corrosion owner address could not be read.")
	}
	var lastError error
	for range 30 {
		if _, lastError = Query(strings.TrimSpace(string(owner)), "SELECT COUNT(*) FROM ingress_http_routes"); lastError == nil {
			return true, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false, errors.New("Corrosion did not apply the ingress schema: " + lastError.Error())
}
