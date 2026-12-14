package transfer

// Database dumps to S3, restores from S3 (decision 0010), and imports of
// uploaded files (decision 0034).
//
// `database.dump.v1` runs the fixed dump command of an engine in a workload
// container and uploads its output like a volume backup.
// `database.restore.v1` downloads a dump, checks it, and streams it into the
// fixed restore command of the engine. `database.import.v1` also accepts a
// gzip or an uncompressed file, an SQL file for `psql`, `mysql` or
// `mariadb`, and a download from Flux (`Agent.Download`).
// `database.import.host_file.v1` also imports a file on the Node host in
// place (`host_path`), and inspects the first 1 MiB of such a file
// (`database.import.inspect`). A request names the
// engine, the database, the compression, and the format, never a command;
// the commands read the credentials from the environment and the secret
// files of the container, so no credential passes through Sentinel.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	// restoreDirectory holds dumps until their checksum is verified,
	// relative to the root of the host.
	restoreDirectory = "var/lib/coolify/database-restores"
	// restoreReserveBytes is the free space that stays on the file system of
	// the restore directory.
	restoreReserveBytes uint64 = 1024 * 1024 * 1024
	// downloadMessageLimit is the largest DownloadChunk that Sentinel
	// accepts from Flux.
	downloadMessageLimit = 2 * 1024 * 1024
	inspectTimeout       = 20 * time.Second
	// partsPerSize: the part size doubles every this many parts, so a small
	// dump uses small parts and the S3 limit of 10000 parts still holds
	// about 970 GiB.
	partsPerSize uint32 = 2_000
)

// secretFunction reads the password of `$1` (a variable name) from
// `$1_FILE` or `$1`.
const secretFunction = `secret() { eval "file=\${${1}_FILE:-}"; if [ -n "$file" ]; then cat "$file"; else eval "printf '%s' \"\${${1}:-}\""; fi; }
`

const postgres = `set -e
user="${POSTGRES_USER:-postgres}"
PGPASSWORD="$(secret POSTGRES_PASSWORD)"
export PGPASSWORD
`
const postgresDump = `exec pg_dump --format=custom --no-acl --no-owner --username="$user" --dbname="$1"`
const postgresDumpAll = `exec pg_dumpall --clean --if-exists --username="$user"`
const postgresRestore = `createdb --username="$user" "$1" 2>/dev/null || true
exec pg_restore --clean --if-exists --no-acl --no-owner --username="$user" --dbname="$1"`
const postgresRestoreAll = `exec psql --quiet --username="$user" --dbname=postgres`

// postgresSQL is an SQL file of one database. It stops at the first error,
// like v4.
const postgresSQL = `createdb --username="$user" "$1" 2>/dev/null || true
exec psql --quiet -v ON_ERROR_STOP=1 --username="$user" --dbname="$1"`

const mysql = `set -e
MYSQL_PWD="$(secret MYSQL_ROOT_PASSWORD)"
export MYSQL_PWD
`
const mariadb = `set -e
MYSQL_PWD="$(secret MARIADB_ROOT_PASSWORD)"
export MYSQL_PWD
`
const mysqlDumpFlags = "--user=root --single-transaction --routines --events --triggers"

const mongodb = `set -e
user="${MONGO_INITDB_ROOT_USERNAME:-}"
config="password: \"$(secret MONGO_INITDB_ROOT_PASSWORD | sed 's/[\\"]/\\&/g')\""
database="${1:-}"
set --
# A database with SSL (decision 0034) can refuse plain connections and ask for
# a client certificate, so the tools connect with TLS and the certificate of
# the server as the client certificate. The tools have no option that only
# skips the host name check, and localhost is not a name of the certificate:
# ` + "`--tlsInsecure`" + ` is safe here because the connection stays in the container.
if [ -f /run/secrets/coolify-ssl-server.pem ] && [ -f /run/secrets/coolify-ca.crt ]; then
  set -- --ssl --sslCAFile=/run/secrets/coolify-ca.crt --sslPEMKeyFile=/run/secrets/coolify-ssl-server.pem --tlsInsecure
fi
`
const mongodbDump = `if [ -n "$database" ]; then set -- "$@" --db="$database"; fi
exec mongodump --quiet --archive --authenticationDatabase=admin --username="$user" --config=/dev/fd/3 "$@" 3<<CONFIG
$config
CONFIG`
const mongodbRestore = `if [ -n "$database" ]; then set -- "$@" --nsInclude="$database.*"; fi
exec mongorestore --quiet --archive --drop --authenticationDatabase=admin --username="$user" --config=/dev/fd/3 "$@" 3<<CONFIG
$config
CONFIG`

// redis: `$1` is the client of the engine, `redis-cli` or `keydb-cli`.
const redis = `set -e
REDISCLI_AUTH="${REDIS_PASSWORD:-}"
export REDISCLI_AUTH
client="$1"
cli() { "$client" --no-auth-warning "$@"; }
check() { if [ "$1" != OK ]; then echo "$1" >&2; exit 1; fi; }
`
const redisDump = `exec "$client" --no-auth-warning --rdb -`

// redisRestore loads the dump without a restart. Redis 7 needs
// `enable-debug-command local`. With AOF, a rewrite makes the restored data
// durable.
const redisRestore = `dir="$(cli CONFIG GET dir | sed -n 2p)"
file="$(cli CONFIG GET dbfilename | sed -n 2p)"
cat > "$dir/$file.coolify-restore"
mv "$dir/$file.coolify-restore" "$dir/$file"
check "$(cli DEBUG RELOAD NOSAVE)"
if [ "$(cli CONFIG GET appendonly | sed -n 2p)" = yes ]; then
  cli BGREWRITEAOF >/dev/null
  while cli INFO persistence | grep -Eq '^aof_rewrite_(in_progress|scheduled):1'; do sleep 1; done
  if ! cli INFO persistence | grep -q '^aof_last_bgrewrite_status:ok'; then echo "The AOF rewrite failed." >&2; exit 1; fi
fi`
const dragonfly = `set -e
REDISCLI_AUTH="${REDIS_PASSWORD:-}"
export REDISCLI_AUTH
cli() { redis-cli --no-auth-warning "$@"; }
check() { if [ "$1" != OK ]; then echo "$1" >&2; exit 1; fi; }
dir="$(cli CONFIG GET dir | sed -n 2p)"
dir="${dir:-.}"
`
const dragonflyDump = `name="coolify-dump-$$"
trap 'rm -f "$dir/$name.rdb"' EXIT
check "$(cli SAVE RDB "$name")"
cat "$dir/$name.rdb"`
const dragonflyRestore = `name="coolify-restore-$$.rdb"
trap 'rm -f "$dir/$name"' EXIT
cat > "$dir/$name"
check "$(cli DFLY LOAD "$name")"`

type engine int

const (
	enginePostgresql engine = iota
	engineMysql
	engineMariadb
	engineMongodb
	engineRedis
	engineKeydb
	engineDragonfly
)

var engines = map[string]engine{
	"postgresql": enginePostgresql,
	"mysql":      engineMysql,
	"mariadb":    engineMariadb,
	"mongodb":    engineMongodb,
	"redis":      engineRedis,
	"keydb":      engineKeydb,
	"dragonfly":  engineDragonfly,
}

// hasDatabases reports whether a dump can name one database.
func (e engine) hasDatabases() bool {
	return e != engineRedis && e != engineKeydb && e != engineDragonfly
}

// script is the `sh -c` script and its arguments. database is empty or
// valid.
func (e engine) script(restore bool, database string) (string, []string) {
	all := database == ""
	mysqlScript := func(prefix, dump, client string) string {
		switch {
		case restore:
			return secretFunction + prefix + "exec " + client + " --user=root"
		case all:
			return secretFunction + prefix + "exec " + dump + " " + mysqlDumpFlags + " --all-databases"
		default:
			return secretFunction + prefix + "exec " + dump + " " + mysqlDumpFlags + ` --databases "$1"`
		}
	}
	var script string
	switch e {
	case enginePostgresql:
		switch {
		case !restore && all:
			script = secretFunction + postgres + postgresDumpAll
		case !restore:
			script = secretFunction + postgres + postgresDump
		case all:
			script = secretFunction + postgres + postgresRestoreAll
		default:
			script = secretFunction + postgres + postgresRestore
		}
	case engineMysql:
		script = mysqlScript(mysql, "mysqldump", "mysql")
	case engineMariadb:
		script = mysqlScript(mariadb, "mariadb-dump", "mariadb")
	case engineMongodb:
		if restore {
			script = secretFunction + mongodb + mongodbRestore
		} else {
			script = secretFunction + mongodb + mongodbDump
		}
	case engineRedis, engineKeydb:
		if restore {
			script = redis + redisRestore
		} else {
			script = redis + redisDump
		}
	case engineDragonfly:
		if restore {
			script = dragonfly + dragonflyRestore
		} else {
			script = dragonfly + dragonflyDump
		}
	}
	switch {
	case e == engineRedis:
		return script, []string{"redis-cli"}
	case e == engineKeydb:
		return script, []string{"keydb-cli"}
	case e == engineDragonfly, all:
		return script, nil
	default:
		return script, []string{database}
	}
}

// sqlScript is the `sh -c` script and its arguments of an SQL file. Only
// Postgres, MySQL, and MariaDB accept SQL.
func (e engine) sqlScript(database string) (string, []string) {
	all := database == ""
	mysqlScript := func(prefix, client string) string {
		if all {
			return secretFunction + prefix + "exec " + client + " --user=root"
		}
		return secretFunction + prefix + client + " --user=root -e \"CREATE DATABASE IF NOT EXISTS \\`$1\\`\"\nexec " + client + ` --user=root "$1"`
	}
	var script string
	switch e {
	case enginePostgresql:
		if all {
			script = secretFunction + postgres + postgresRestoreAll
		} else {
			script = secretFunction + postgres + postgresSQL
		}
	case engineMysql:
		script = mysqlScript(mysql, "mysql")
	case engineMariadb:
		script = mysqlScript(mariadb, "mariadb")
	default:
		return e.script(true, database)
	}
	if all {
		return script, nil
	}
	return script, []string{database}
}

// accepts reports whether the engine accepts a file of format.
func (e engine) accepts(f fileFormat) bool {
	switch e {
	case enginePostgresql:
		return true
	case engineMysql, engineMariadb:
		return f == formatSQL
	default:
		return f == formatDump
	}
}

type compression int

const (
	compressionNone compression = iota
	compressionGzip
	compressionZstd
)

func parseCompression(value string) (compression, bool) {
	switch value {
	case "none":
		return compressionNone, true
	case "gzip":
		return compressionGzip, true
	case "", "zstd":
		return compressionZstd, true
	}
	return 0, false
}

// String is the Rust Debug name, which the identity of a restore holds.
func (c compression) String() string {
	return [...]string{"None", "Gzip", "Zstd"}[c]
}

type fileFormat int

const (
	// formatDump is the restore command of `database.dump.v1`.
	formatDump fileFormat = iota
	// formatSQL is `psql`, `mysql` or `mariadb`.
	formatSQL
)

func parseFormat(value string) (fileFormat, bool) {
	switch value {
	case "", "dump":
		return formatDump, true
	case "sql":
		return formatSQL, true
	}
	return 0, false
}

func (f fileFormat) String() string { return [...]string{"Dump", "Sql"}[f] }

// archiveSource is where the archive comes from: a presigned GetObject URL,
// a one-time transfer of Flux, or a file on the Node host.
type archiveSource struct {
	url        string
	transferID string
	hostPath   string
}

// restoreMode is the command type of a DatabaseRestoreRequest.
type restoreMode int

const (
	// modeRestore is `database.restore.v1`.
	modeRestore restoreMode = iota
	// modeImport is `database.import.v1`.
	modeImport
	// modeImportHostFile is `database.import.host_file.v1`, which also
	// accepts `host_path`.
	modeImportHostFile
)

// restorePlan is a validated restore or import.
type restorePlan struct {
	engine      engine
	compression compression
	format      fileFormat
	source      archiveSource
}

func validDatabase(value string) bool {
	if len(value) < 1 || len(value) > 64 || value[0] == '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validateTarget(container, engineName, database string) (engine, error) {
	if !protocol.ValidContainerName(container) {
		return 0, errors.New("The container name is invalid.")
	}
	e, ok := engines[engineName]
	if !ok {
		return 0, errors.New("The database engine is not supported.")
	}
	if database != "" && (!e.hasDatabases() || !validDatabase(database)) {
		return 0, errors.New("The database name is invalid.")
	}
	return e, nil
}

func validateDump(request *controlv1.DatabaseDumpRequest) error {
	if !validID(request.GetDumpId()) {
		return errors.New("The dump ID is invalid.")
	}
	if _, err := validateTarget(request.GetContainerName(), request.GetEngine(), request.GetDatabase()); err != nil {
		return err
	}
	if !validPartURLs(request.GetPartUrls()) {
		return errors.New("A part URL is invalid.")
	}
	return nil
}

func validateDatabaseRestore(request *controlv1.DatabaseRestoreRequest) error {
	_, err := plan(request, modeRestore)
	return err
}

func validateImport(request *controlv1.DatabaseRestoreRequest) error {
	_, err := plan(request, modeImport)
	return err
}

func validateHostFileImport(request *controlv1.DatabaseRestoreRequest) error {
	_, err := plan(request, modeImportHostFile)
	return err
}

// plan validates a DatabaseRestoreRequest of the command type mode.
func plan(request *controlv1.DatabaseRestoreRequest, mode restoreMode) (restorePlan, error) {
	if !validID(request.GetRestoreId()) {
		return restorePlan{}, errors.New("The restore ID is invalid.")
	}
	e, err := validateTarget(request.GetContainerName(), request.GetEngine(), request.GetDatabase())
	if err != nil {
		return restorePlan{}, err
	}
	hostPath := request.GetHostPath()
	// A host file needs no checksum: Sentinel reads it in place.
	if !(hostPath != "" && request.GetSha256() == "") && !validSHA256Hex(request.GetSha256()) {
		return restorePlan{}, errors.New("The checksum is invalid.")
	}
	c, ok := parseCompression(request.GetCompression())
	if !ok {
		return restorePlan{}, errors.New("The compression is not supported.")
	}
	f, ok := parseFormat(request.GetFormat())
	if !ok {
		return restorePlan{}, errors.New("The file format is not supported.")
	}
	imports := mode != modeRestore
	var source archiveSource
	if imports {
		if hostPath != "" && mode != modeImportHostFile {
			return restorePlan{}, errors.New("An import from a host path needs database.import.host_file.v1.")
		}
		hasURL, hasTransfer, hasHostPath := request.GetUrl() != "", request.GetTransferId() != "", hostPath != ""
		switch {
		case hasURL && !hasTransfer && !hasHostPath:
			if !validURL(request.GetUrl()) {
				return restorePlan{}, errors.New("The download URL is invalid.")
			}
			source.url = request.GetUrl()
		case !hasURL && hasTransfer && !hasHostPath:
			if !validID(request.GetTransferId()) {
				return restorePlan{}, errors.New("The transfer ID is invalid.")
			}
			source.transferID = request.GetTransferId()
		case !hasURL && !hasTransfer && hasHostPath:
			if !validHostPath(hostPath) {
				return restorePlan{}, errors.New("The host path is invalid.")
			}
			source.hostPath = hostPath
		default:
			return restorePlan{}, errors.New("An import needs a download URL, a transfer, or a host path.")
		}
	} else {
		if request.GetTransferId() != "" || hostPath != "" || c != compressionZstd || f != formatDump {
			return restorePlan{}, errors.New("A restore accepts only a zstd dump from a URL. An import needs database.import.v1.")
		}
		if !validURL(request.GetUrl()) {
			return restorePlan{}, errors.New("The download URL is invalid.")
		}
		source.url = request.GetUrl()
	}
	if !e.accepts(f) {
		return restorePlan{}, errors.New("The database engine does not accept this file format.")
	}
	if imports && e == enginePostgresql && f == formatDump && request.GetDatabase() == "" {
		return restorePlan{}, errors.New("A Postgres dump needs the name of its database.")
	}
	return restorePlan{engine: e, compression: c, format: f, source: source}, nil
}

// removeDatabaseLeftovers deletes the archives that an earlier Sentinel
// process left. No restore runs when Sentinel starts.
func removeDatabaseLeftovers(root string) {
	directory := filepath.Join(root, restoreDirectory)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	removed := 0
	for _, entry := range entries {
		if entry.Type().IsRegular() && os.Remove(filepath.Join(directory, entry.Name())) == nil {
			removed++
		}
	}
	if removed > 0 {
		slog.Info("Sentinel deleted the database archives of an earlier process", "removed", removed)
	}
}

// runningWorkload is the ID of a running workload container: it carries
// `coolify.managed=true` and `coolify.workload`, and is not one of
// Sentinel's own containers. The dump and the restore use the ID, so a
// container that is replaced under the same name is never used.
func runningWorkload(podman, name string) (string, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, "container", "inspect", name), inspectTimeout)
	if err != nil {
		return "", errors.New("Podman could not inspect the container.")
	}
	if !output.Success {
		return "", errors.New("The database container does not exist.")
	}
	invalid := errors.New("Podman returned invalid container data.")
	var containers []any
	if err := json.Unmarshal(output.Stdout, &containers); err != nil || containers == nil {
		return "", invalid
	}
	if len(containers) == 0 {
		return "", errors.New("The database container does not exist.")
	}
	container, _ := containers[0].(map[string]any)
	config, _ := container["Config"].(map[string]any)
	labels, _ := config["Labels"].(map[string]any)
	label := func(key string) (string, bool) {
		value, ok := labels[key].(string)
		return value, ok
	}
	managed, _ := label("coolify.managed")
	workload, _ := label("coolify.workload")
	_, service := label("coolify.service")
	if managed != "true" || workload == "" || service {
		return "", errors.New("The container is not a workload that Coolify manages.")
	}
	state, _ := container["State"].(map[string]any)
	if running, ok := state["Running"].(bool); !ok || !running {
		return "", errors.New("The database container is not running.")
	}
	id, _ := container["Id"].(string)
	if id == "" {
		return "", invalid
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return "", invalid
		}
	}
	return id, nil
}

// dumpPartSize doubles every partsPerSize parts.
func dumpPartSize(partNumber uint32) uint64 {
	shift := min((max(partNumber, 1)-1)/partsPerSize, 16)
	return min(partSizeMin<<shift, partSizeMax)
}

func (u *unit) dump(request *controlv1.DatabaseDumpRequest) (*controlv1.VolumeBackupResult, error) {
	if err := validateDump(request); err != nil {
		return nil, err
	}
	e, _ := validateTarget(request.GetContainerName(), request.GetEngine(), request.GetDatabase())
	podman := u.node.Podman
	container := request.GetContainerName()
	database := request.GetDatabase()
	return u.startOrPollBackup(request.GetDumpId(), fmt.Sprintf("database %s %s %s", container, request.GetEngine(), database),
		request.GetPartUrls(), request.GetAbort(), func() (backupRunner, error) {
			id, err := runningWorkload(podman, container)
			if err != nil {
				return nil, err
			}
			return func(b *backup) (uint64, string, error) {
				script, arguments := e.script(false, database)
				command := exec.Command(podman, append([]string{"exec", id, "sh", "-c", script, "sh"}, arguments...)...)
				return uploadCompressed(command, "The dump command", []int{0}, dumpPartSize, b)
			}, nil
		})
}

// restoreDatabase runs a DatabaseRestoreRequest of the command type mode.
func (u *unit) restoreDatabase(request *controlv1.DatabaseRestoreRequest, mode restoreMode) (*controlv1.VolumeRestoreResult, error) {
	p, err := plan(request, mode)
	if err != nil {
		return nil, err
	}
	podman := u.node.Podman
	container := request.GetContainerName()
	database := request.GetDatabase()
	sum := request.GetSha256()
	archiveBytes := request.GetArchiveBytes()
	identity := fmt.Sprintf("database %s %s %s %s %s %s", container, request.GetEngine(), database, sum, p.compression, p.format)
	file := filepath.Join(u.node.Root, restoreDirectory, request.GetRestoreId()+".download")
	if p.source.hostPath != "" {
		identity += fmt.Sprintf(" host %q", p.source.hostPath)
		file = filepath.Join(u.node.Root, p.source.hostPath)
	}
	return u.startOrPollRestore(request.GetRestoreId(), identity, archiveBytes, func() (restoreRunner, error) {
		var size uint64
		if p.source.hostPath != "" {
			if size, err = statHostFile(file); err != nil {
				return nil, err
			}
			if archiveBytes > 0 && size != archiveBytes {
				return nil, errFileChanged
			}
		}
		id, err := runningWorkload(podman, container)
		if err != nil {
			return nil, err
		}
		script, arguments := p.engine.script(true, database)
		if p.format == formatSQL {
			script, arguments = p.engine.sqlScript(database)
		}
		if p.source.hostPath != "" {
			// The file stays: it belongs to the user, not to Sentinel.
			return func(r *restore) error {
				if err := checkHostFile(file, size, sum, r); err != nil {
					return err
				}
				return apply(podman, id, script, arguments, file, p.compression)
			}, nil
		}
		return func(r *restore) error {
			err := downloadToFile(p.source, sum, archiveBytes, file, r)
			if err == nil {
				err = apply(podman, id, script, arguments, file, p.compression)
			}
			_ = os.Remove(file)
			return err
		}, nil
	})
}

const (
	// hostPathMaxBytes is the longest host path, PATH_MAX of Linux.
	hostPathMaxBytes = 4096
	// inspectHeadBytes is the most that `database.import.inspect` reads.
	inspectHeadBytes = 1024 * 1024
)

var errFileChanged = errors.New("The file changed since it was checked. Check it again.")

// validHostPath accepts an absolute, clean path without NUL bytes.
func validHostPath(path string) bool {
	return path != "" && len(path) <= hostPathMaxBytes && filepath.IsAbs(path) &&
		filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// statHostFile returns the size of the regular file at path, following
// symlinks.
func statHostFile(path string) (uint64, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, errors.New("The file does not exist on the server.")
	}
	if err != nil {
		return 0, errors.New("The file could not be read on the server.")
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("The host path is not a regular file.")
	}
	return uint64(info.Size()), nil
}

// openHostFile opens the regular file at path for reading. O_NONBLOCK keeps
// a FIFO that replaced the file from blocking the open; the file is checked
// again after the open.
func openHostFile(path string) (*os.File, uint64, error) {
	if _, err := statHostFile(path); err != nil {
		return nil, 0, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, errors.New("The file could not be read on the server.")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, 0, errors.New("The host path is not a regular file.")
	}
	return file, uint64(info.Size()), nil
}

// checkHostFile reports the host file as transferred and, with a checksum,
// reads it once to check its size and SHA-256, like a download.
func checkHostFile(path string, size uint64, sum string, r *restore) error {
	r.setBytesTotal(size)
	if sum == "" {
		r.setBytesDone(size)
		return nil
	}
	file, _, err := openHostFile(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hasher := sha256.New()
	var done uint64
	err = copyChunks(file, func(chunk []byte) error {
		hasher.Write(chunk)
		done += uint64(len(chunk))
		r.setBytesDone(done)
		return nil
	})
	if err != nil {
		return errors.New("The file could not be read on the server.")
	}
	if done != size {
		return errFileChanged
	}
	if hexSum(hasher) != sum {
		return errors.New("The checksum of the file does not match.")
	}
	return nil
}

func validateImportInspect(request *controlv1.DatabaseImportInspectRequest) error {
	if !validHostPath(request.GetPath()) {
		return errors.New("The host path is invalid.")
	}
	return nil
}

// inspectImport returns the size and the first 1 MiB of a regular file on
// the host, for `database.import.inspect`.
func (u *unit) inspectImport(request *controlv1.DatabaseImportInspectRequest) (*controlv1.DatabaseImportInspectResult, error) {
	if err := validateImportInspect(request); err != nil {
		return nil, err
	}
	file, size, err := openHostFile(filepath.Join(u.node.Root, request.GetPath()))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if size == 0 {
		return nil, errors.New("The file is empty.")
	}
	head := make([]byte, min(size, inspectHeadBytes))
	read, err := io.ReadFull(file, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errors.New("The file could not be read on the server.")
	}
	return &controlv1.DatabaseImportInspectResult{SizeBytes: size, Head: head[:read]}, nil
}

// ensureFreeSpace refuses a download that does not fit with 1 GiB that
// stays free.
func ensureFreeSpace(directory string, archiveBytes uint64) error {
	if archiveBytes == 0 {
		return nil
	}
	available, ok := host.AvailableBytes(directory)
	if !ok {
		return nil
	}
	needed := saturatingAdd(archiveBytes, restoreReserveBytes)
	if available >= needed {
		return nil
	}
	return fmt.Errorf("The Node has %s free, but the file needs %s (its size and 1 GiB that stays free). Free disk space, then try again.",
		host.HumanBytes(available), host.HumanBytes(needed))
}

// downloadToFile downloads the archive to file and checks its size and
// SHA-256, so a wrong or damaged archive never reaches the database.
func downloadToFile(source archiveSource, sum string, archiveBytes uint64, file string, r *restore) error {
	directory := filepath.Dir(file)
	if os.MkdirAll(directory, 0o777) != nil {
		return errors.New("The restore directory could not be created.")
	}
	if err := ensureFreeSpace(directory, archiveBytes); err != nil {
		return err
	}
	output, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.New("The restore file could not be created.")
	}
	defer output.Close()
	hasher := sha256.New()
	var done uint64
	write := func(chunk []byte) error {
		hasher.Write(chunk)
		if _, err := output.Write(chunk); err != nil {
			return errors.New("The archive could not be written to the Node.")
		}
		done += uint64(len(chunk))
		r.setBytesDone(done)
		return nil
	}
	if source.transferID != "" {
		err = fluxDownload(source.transferID, write)
	} else {
		client := newHTTPClient()
		defer client.CloseIdleConnections()
		var response *http.Response
		if response, err = getArchive(client, source.url, r); err == nil {
			err = copyChunks(response.Body, write)
			response.Body.Close()
		}
	}
	if err != nil {
		return err
	}
	if output.Sync() != nil {
		return errors.New("The archive could not be written to the Node.")
	}
	if archiveBytes > 0 && done != archiveBytes {
		return fmt.Errorf("The archive has %d bytes, but the backup recorded %d.", done, archiveBytes)
	}
	if hexSum(hasher) != sum {
		return errors.New("The checksum of the archive does not match the backup.")
	}
	return nil
}

// fluxDownload streams the Flux transfer transferID of the current
// connection to write.
func fluxDownload(transferID string, write func([]byte) error) error {
	link, ok := control.CurrentFluxLink()
	if !ok {
		return errors.New("Sentinel is not connected to Flux.")
	}
	authorization := "Bearer " + link.Credential
	for i := 0; i < len(authorization); i++ {
		if c := authorization[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return errors.New("The Flux credential is invalid.")
		}
	}
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), "authorization", authorization))
	defer cancel()
	client := controlv1.NewAgentClient(link.Conn)
	stream, err := client.Download(ctx, &controlv1.DownloadRequest{TransferId: transferID}, grpc.MaxCallRecvMsgSize(downloadMessageLimit))
	if err != nil {
		return fmt.Errorf("Flux refused the download: %s", status.Convert(err).Message())
	}
	// Flux refuses a download with a response without messages; the status
	// of that response is a refusal, as in tonic.
	header, err := stream.Header()
	if err != nil {
		return fmt.Errorf("Flux refused the download: %s", status.Convert(err).Message())
	}
	refused := header == nil
	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if refused {
				return fmt.Errorf("Flux refused the download: %s", status.Convert(err).Message())
			}
			return fmt.Errorf("The download from Flux failed: %s", status.Convert(err).Message())
		}
		refused = false
		if err := write(chunk.GetData()); err != nil {
			return err
		}
	}
}

// decompressor is the command that decompresses the archive to its stdout,
// or nil.
func decompressor(c compression, file string) (*exec.Cmd, string) {
	switch c {
	case compressionGzip:
		return exec.Command("gzip", "-d", "-c", file), "gzip"
	case compressionZstd:
		return exec.Command("zstd", "-d", "-q", "-c", file), "zstd"
	}
	return nil, ""
}

// apply streams the archive, decompressed, into the restore command in the
// container.
func apply(podman, id, script string, arguments []string, file string, c compression) error {
	decompress, program := decompressor(c, file)
	var decompressErrors, restoreErrors bytes.Buffer
	var input *os.File
	if decompress != nil {
		pipeOut, pipeIn, err := os.Pipe()
		if err != nil {
			return fmt.Errorf("%s could not be started.", program)
		}
		decompress.Stdout = pipeIn
		decompress.Stderr = &decompressErrors
		err = decompress.Start()
		pipeIn.Close()
		if err != nil {
			pipeOut.Close()
			return spawnError(err, program)
		}
		input = pipeOut
	} else {
		archive, err := os.Open(file)
		if err != nil {
			return errors.New("The archive could not be read.")
		}
		input = archive
	}
	restore := exec.Command(podman, append([]string{"exec", "-i", id, "sh", "-c", script, "sh"}, arguments...)...)
	restore.Stdin = input
	restore.Stderr = &restoreErrors
	err := restore.Start()
	input.Close()
	if err != nil {
		if decompress != nil {
			_ = decompress.Process.Kill()
			_ = decompress.Wait()
		}
		return spawnError(err, "podman")
	}
	_ = restore.Wait()
	if decompress != nil {
		_ = decompress.Wait()
		if !succeeded(decompress) {
			return fmt.Errorf("%s failed: %s", program, drained(&decompressErrors))
		}
	}
	if !succeeded(restore) {
		return fmt.Errorf("The restore command failed: %s", drained(&restoreErrors))
	}
	return nil
}
