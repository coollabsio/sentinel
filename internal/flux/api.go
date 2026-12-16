package flux

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	commandTimeout   = 10 * time.Second
	deployTimeout    = 10 * time.Minute
	lifecycleTimeout = 2 * time.Minute
	// The body limit of a route without its own, as in axum.
	defaultBodyLimit = 2 * 1024 * 1024
)

// apiError is an internal API error. A failed Sentinel command keeps the
// message that Sentinel reported.
type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return e.message }

func newAPIError(status int, message string) *apiError {
	return &apiError{status: status, message: message}
}

var errInvalidSentinelResponse = newAPIError(http.StatusBadGateway, "invalid Sentinel response")

type internalAPI struct {
	registry *ConnectionRegistry
	token    string
}

// noContent is the result of a handler that answers 204.
type noContent struct{}

// NewInternalAPI returns the HTTP handler of the internal command API that
// Coolify calls with token.
func NewInternalAPI(registry *ConnectionRegistry, token string) http.Handler {
	a := &internalAPI{registry: registry, token: token}
	routes := map[string]http.HandlerFunc{
		"/v1/servers/revoke":                         jsonRoute(a, defaultBodyLimit, serverRevoke),
		"/v1/commands/system.ping":                   jsonRoute(a, defaultBodyLimit, ping),
		"/v1/commands/system.info":                   jsonRoute(a, defaultBodyLimit, systemInfo),
		"/v1/commands/container.list":                jsonRoute(a, defaultBodyLimit, containerList),
		"/v1/commands/logs.read":                     jsonRoute(a, defaultBodyLimit, logsRead),
		"/v1/commands/container.logs":                jsonRoute(a, defaultBodyLimit, containerLogs),
		"/v1/commands/trust.bundle.update":           jsonRoute(a, defaultBodyLimit, trustBundleUpdate),
		"/v1/commands/network.cluster.leave":         jsonRoute(a, defaultBodyLimit, clusterLeave),
		"/v1/commands/workload.deploy":               jsonRoute(a, workloadDeployBodyLimit, workloadDeploy),
		"/v1/commands/workload.lifecycle":            jsonRoute(a, defaultBodyLimit, workloadLifecycle),
		"/v1/commands/network.wireguard.key.ensure":  jsonRoute(a, defaultBodyLimit, wireguardKeyEnsure),
		"/v1/commands/network.wireguard.inspect":     jsonRoute(a, defaultBodyLimit, wireguardInspect),
		"/v1/commands/network.wireguard.reconcile":   jsonRoute(a, defaultBodyLimit, wireguardReconcile),
		"/v1/commands/network.firewall.inspect":      jsonRoute(a, defaultBodyLimit, firewallInspect),
		"/v1/commands/network.firewall.reconcile":    jsonRoute(a, defaultBodyLimit, firewallReconcile),
		"/v1/commands/discovery.corrosion.inspect":   jsonRoute(a, defaultBodyLimit, corrosionInspect),
		"/v1/commands/discovery.corrosion.reconcile": jsonRoute(a, defaultBodyLimit, corrosionReconcile),
		"/v1/commands/ingress.reconcile":             jsonRoute(a, ingressReconcileBodyLimit, ingressReconcile),
		"/v1/commands/ingress.certificate.import":    jsonRoute(a, defaultBodyLimit, ingressCertificateImport),
		"/v1/commands/image.build":                   jsonRoute(a, defaultBodyLimit, imageBuild),
		"/v1/commands/image.load":                    jsonRoute(a, defaultBodyLimit, imageLoad),
		"/v1/commands/image.serve":                   jsonRoute(a, defaultBodyLimit, imageServe),
		"/v1/commands/image.fetch":                   jsonRoute(a, defaultBodyLimit, imageFetch),
		"/v1/commands/image.prune":                   jsonRoute(a, defaultBodyLimit, imagePrune),
		"/v1/commands/workload.reconcile":            jsonRoute(a, reconcileBodyLimit, workloadReconcile),
		"/v1/commands/builder.reconcile":             jsonRoute(a, defaultBodyLimit, builderReconcile),
		"/v1/commands/volume.delete":                 jsonRoute(a, defaultBodyLimit, volumeDelete),
		"/v1/commands/volume.serve":                  jsonRoute(a, defaultBodyLimit, volumeServe),
		"/v1/commands/volume.receive":                jsonRoute(a, defaultBodyLimit, volumeReceive),
		"/v1/commands/volume.backup":                 jsonRoute(a, defaultBodyLimit, volumeBackup),
		"/v1/commands/volume.restore":                jsonRoute(a, defaultBodyLimit, volumeRestore),
		"/v1/commands/volume.import":                 jsonRoute(a, defaultBodyLimit, volumeImport),
		"/v1/commands/database.dump":                 jsonRoute(a, defaultBodyLimit, databaseDump),
		"/v1/commands/database.restore":              jsonRoute(a, defaultBodyLimit, databaseRestore),
		"/v1/commands/database.import":               jsonRoute(a, defaultBodyLimit, databaseImport),
		"/v1/commands/database.import.inspect":       jsonRoute(a, defaultBodyLimit, databaseImportInspect),
		"/v1/transfers":                              jsonRoute(a, defaultBodyLimit, transferRegister),
		"/v1/commands/workload.exec":                 jsonRoute(a, defaultBodyLimit, workloadExec),
		"/v1/terminals":                              jsonRoute(a, defaultBodyLimit, terminalOpen),
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path := request.URL.EscapedPath()
		if handler, ok := routes[path]; ok {
			if request.Method != http.MethodPost {
				methodNotAllowed(writer, "POST")
				return
			}
			handler(writer, request)
			return
		}
		segments := strings.Split(path, "/")
		switch {
		case len(segments) == 4 && segments[1] == "v1" && segments[2] == "transfers" && segments[3] != "":
			if request.Method != http.MethodDelete {
				methodNotAllowed(writer, "DELETE")
				return
			}
			if transferID, ok := pathParameter(writer, "transfer_id", segments[3]); ok {
				a.transferDelete(writer, request, transferID)
			}
		case len(segments) == 5 && segments[1] == "v1" && segments[2] == "terminals" && segments[3] != "" && segments[4] == "attach":
			if request.Method != http.MethodGet && request.Method != http.MethodHead {
				methodNotAllowed(writer, "GET,HEAD")
				return
			}
			if sessionID, ok := pathParameter(writer, "session_id", segments[3]); ok {
				a.terminalAttach(writer, request, sessionID)
			}
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	})
}

func methodNotAllowed(writer http.ResponseWriter, allow string) {
	writer.Header().Set("Allow", allow)
	writer.WriteHeader(http.StatusMethodNotAllowed)
}

// pathParameter percent-decodes a path segment like axum: an invalid escape
// stays as it is, and the result must be UTF-8.
func pathParameter(writer http.ResponseWriter, name, segment string) (string, bool) {
	decoded := make([]byte, 0, len(segment))
	for index := 0; index < len(segment); index++ {
		if segment[index] == '%' && index+2 < len(segment) && isHex(segment[index+1]) && isHex(segment[index+2]) {
			value, _ := strconv.ParseUint(segment[index+1:index+3], 16, 8)
			decoded = append(decoded, byte(value))
			index += 2
			continue
		}
		decoded = append(decoded, segment[index])
	}
	if !utf8.Valid(decoded) {
		writeText(writer, http.StatusBadRequest, "Invalid URL: Invalid UTF-8 in `"+name+"`")
		return "", false
	}
	return string(decoded), true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// ServeInternalAPI serves the internal command API on listener until it
// fails.
func ServeInternalAPI(listener net.Listener, registry *ConnectionRegistry, token string) error {
	slog.Info("Flux internal command API is listening", "listen", listener.Addr().String())
	return (&http.Server{Handler: NewInternalAPI(registry, token)}).Serve(listener)
}

// jsonRoute decodes the JSON body like the axum Json extractor before the
// handler runs, so a malformed body is refused before the token is checked.
func jsonRoute[Request any](a *internalAPI, limit int64, handle func(context.Context, *internalAPI, http.Header, *Request) (any, error)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !jsonContentType(request.Header.Get("Content-Type")) {
			writeText(writer, http.StatusUnsupportedMediaType, "Expected request with `Content-Type: application/json`")
			return
		}
		body, withinLimit, err := readBody(request.Body, limit)
		if err != nil {
			writeText(writer, http.StatusBadRequest, "Failed to buffer the request body: "+err.Error())
			return
		}
		if !withinLimit {
			writeText(writer, http.StatusRequestEntityTooLarge, "Failed to buffer the request body: length limit exceeded")
			return
		}
		var decoded Request
		if err := decodeStrict(body, &decoded); err != nil {
			if err.(*jsonError).syntax {
				writeText(writer, http.StatusBadRequest, "Failed to parse the request body as JSON: "+err.Error())
			} else {
				writeText(writer, http.StatusUnprocessableEntity, "Failed to deserialize the JSON body into the target type: "+err.Error())
			}
			return
		}
		response, err := handle(request.Context(), a, request.Header, &decoded)
		if err != nil {
			writeAPIError(writer, err)
			return
		}
		if _, ok := response.(noContent); ok {
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(writer, response)
	}
}

func writeAPIError(writer http.ResponseWriter, err error) {
	var failure *apiError
	if errors.As(err, &failure) {
		writeText(writer, failure.status, failure.message)
		return
	}
	writeText(writer, http.StatusInternalServerError, err.Error())
}

// jsonContentType accepts application/json and application/*+json.
func jsonContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	kind, subtype, ok := strings.Cut(mediaType, "/")
	return ok && kind == "application" && (subtype == "json" || strings.HasSuffix(subtype, "+json"))
}

// authorize checks the internal API bearer token in constant time.
func (a *internalAPI) authorize(header http.Header) error {
	presented, ok := strings.CutPrefix(header.Get("Authorization"), "Bearer ")
	if !ok {
		presented = ""
	}
	if a.token == "" || subtle.ConstantTimeCompare([]byte(presented), []byte(a.token)) != 1 {
		return newAPIError(http.StatusUnauthorized, "unauthorized")
	}
	return nil
}

func validServerID(serverID string) bool {
	return serverID != "" && len(serverID) <= 255
}

func validCommandID(commandID string) bool {
	if commandID == "" || len(commandID) > 128 {
		return false
	}
	for i := 0; i < len(commandID); i++ {
		if !isASCIIAlphanumeric(commandID[i]) && commandID[i] != '-' && commandID[i] != '_' {
			return false
		}
	}
	return true
}

var errInvalidCommandRequest = newAPIError(http.StatusUnprocessableEntity, "invalid command request")

func validCommandRequest(serverID, commandID string) error {
	if !validServerID(serverID) || !validCommandID(commandID) {
		return errInvalidCommandRequest
	}
	return nil
}

// dispatch sends command, whose payload is set, to serverID and returns its
// successful result.
func (a *internalAPI) dispatch(ctx context.Context, serverID string, command *v1.Command, timeout time.Duration) (*v1.CommandResult, error) {
	now := NowMillis()
	command.PayloadVersion = 1
	command.CreatedAtUnixMs = now
	command.ExpiresAtUnixMs = now + timeout.Milliseconds()
	result, err := a.registry.Dispatch(ctx, serverID, command, timeout)
	if err != nil {
		return nil, dispatchError(err)
	}
	if result.Status != v1.CommandStatus_COMMAND_STATUS_SUCCEEDED {
		return nil, commandFailed(result)
	}
	return result, nil
}

// dispatchWithTimeout checks the token and the IDs, then dispatches.
func (a *internalAPI) dispatchWithTimeout(ctx context.Context, header http.Header, serverID, commandID, commandType string, command *v1.Command, timeout time.Duration) (*v1.CommandResult, error) {
	if err := a.authorize(header); err != nil {
		return nil, err
	}
	if err := validCommandRequest(serverID, commandID); err != nil {
		return nil, err
	}
	command.CommandId = commandID
	command.CommandType = commandType
	return a.dispatch(ctx, serverID, command, timeout)
}

func (a *internalAPI) dispatchNetwork(ctx context.Context, header http.Header, serverID, commandID, commandType string, command *v1.Command) (*v1.CommandResult, error) {
	return a.dispatchWithTimeout(ctx, header, serverID, commandID, commandType, command, lifecycleTimeout)
}

// requireCapabilities refuses a request whose fields need capabilities that
// the connection of serverID lacks: an older Sentinel would ignore them.
func (a *internalAPI) requireCapabilities(serverID string, needed []string) error {
	if len(needed) == 0 {
		return nil
	}
	connection, ok := a.registry.Get(serverID)
	if !ok {
		return dispatchError(DispatchOffline)
	}
	for _, capability := range needed {
		if !slices.Contains(connection.Capabilities, capability) {
			return dispatchError(DispatchUnsupported)
		}
	}
	return nil
}

func commandFailed(result *v1.CommandResult) error {
	if failure := result.GetError(); failure != nil && strings.TrimSpace(failure.Message) != "" {
		return newAPIError(http.StatusBadGateway, failure.Message)
	}
	return newAPIError(http.StatusBadGateway, "Sentinel command failed")
}

func dispatchError(err error) error {
	var dispatch CommandDispatchError
	if !errors.As(err, &dispatch) {
		return err
	}
	switch dispatch {
	case DispatchOffline:
		return newAPIError(http.StatusNotFound, "server is not connected")
	case DispatchUnsupported:
		return newAPIError(http.StatusConflict, "command is not supported")
	case DispatchSend:
		return newAPIError(http.StatusServiceUnavailable, "connection closed")
	case DispatchQueueFull:
		return newAPIError(http.StatusServiceUnavailable, "connection is busy")
	case DispatchTimeout:
		return newAPIError(http.StatusGatewayTimeout, "command timed out")
	case DispatchDuplicate:
		return newAPIError(http.StatusConflict, "command is already running")
	case DispatchDisconnected:
		// The command may have run: like a timeout, the result is unknown.
		return newAPIError(http.StatusGatewayTimeout, "connection closed before the result")
	}
	return err
}

func secondsDuration(seconds uint64) time.Duration {
	return time.Duration(min(seconds, uint64(1<<63-1)/uint64(time.Second))) * time.Second
}
