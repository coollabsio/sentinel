package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/trust"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	connectTimeout = 10 * time.Second
	messageLimit   = 16 * 1024 * 1024
	// commandQueue is the number of commands received but not started. Each
	// lane runs one at a time.
	commandQueue = 64
	// statusResendInterval resends statuses that Flux did not acknowledge.
	statusResendInterval = 10 * time.Second
)

// FluxTransport is how Sentinel reaches Flux.
type FluxTransport int

const (
	FluxPlaintext FluxTransport = iota
	FluxTLS
)

func (t FluxTransport) String() string {
	if t == FluxTLS {
		return "Tls"
	}
	return "Plaintext"
}

// FluxConnectionError is why a Flux connection failed. Its text is the Rust
// Display text.
type FluxConnectionError int

const (
	ErrInvalidEndpoint FluxConnectionError = iota + 1
	ErrInvalidCredential
	ErrConnection
	ErrHandshake
	ErrMissingCA
	ErrInvalidCA
	ErrTrustBundleVersionMismatch
	ErrPlaintextRejected
)

func (e FluxConnectionError) Error() string {
	switch e {
	case ErrInvalidEndpoint:
		return "invalid Flux endpoint"
	case ErrInvalidCredential:
		return "invalid Flux credential"
	case ErrConnection:
		return "Flux connection failed"
	case ErrHandshake:
		return "Flux handshake failed"
	case ErrMissingCA:
		return "Flux CA bundle is missing"
	case ErrInvalidCA:
		return "Flux CA bundle is invalid"
	case ErrTrustBundleVersionMismatch:
		return "Flux trust bundle version does not match the assignment"
	case ErrPlaintextRejected:
		return "plaintext Flux connections are disabled"
	}
	return "Flux connection error"
}

// TransportFromURL picks the transport from the URL scheme. http needs
// allowPlaintext.
func TransportFromURL(u *url.URL, allowPlaintext bool) (FluxTransport, error) {
	switch u.Scheme {
	case "http":
		if allowPlaintext {
			return FluxPlaintext, nil
		}
		return 0, ErrPlaintextRejected
	case "https":
		return FluxTLS, nil
	}
	return 0, ErrInvalidEndpoint
}

// FluxLink is the gRPC connection and credential of the current Flux
// connection. A database import downloads its file with Agent.Download on
// it.
type FluxLink struct {
	Conn       *grpc.ClientConn
	Credential string
}

var fluxLink struct {
	sync.Mutex
	generation uint64
	current    *FluxLink
	owner      uint64
}

// CurrentFluxLink is the link of the open Flux connection, if any.
func CurrentFluxLink() (FluxLink, bool) {
	fluxLink.Lock()
	defer fluxLink.Unlock()
	if fluxLink.current == nil {
		return FluxLink{}, false
	}
	return *fluxLink.current, true
}

// setFluxLink publishes link and returns the function that clears it when
// its connection ends.
func setFluxLink(link FluxLink) (clear func()) {
	fluxLink.Lock()
	fluxLink.generation++
	generation := fluxLink.generation
	fluxLink.current, fluxLink.owner = &link, generation
	fluxLink.Unlock()
	return func() {
		fluxLink.Lock()
		defer fluxLink.Unlock()
		if fluxLink.owner == generation {
			fluxLink.current = nil
		}
	}
}

// HelloCapabilities are the capabilities Sentinel offers, in the order of
// its Hello and its assignment request.
func HelloCapabilities() []string {
	capabilities := []string{
		protocol.CapabilitySystemPing,
		protocol.CapabilitySystemInfo,
		protocol.CapabilityContainerList,
		protocol.CapabilityWorkloadDeploy,
		protocol.CapabilityWorkloadResources,
		protocol.CapabilityWorkloadLifecycle,
		protocol.CapabilityWorkloadHealthcheck,
		protocol.CapabilityWorkloadSecrets,
		protocol.CapabilityWorkloadSecretsOwner,
		protocol.CapabilityWorkloadRollingDeploy,
		protocol.CapabilityWorkloadInstances,
		protocol.CapabilityLogsRead,
		protocol.CapabilityContainerLogs,
		protocol.CapabilityTrustBundleUpdate,
		protocol.CapabilityWorkloadReconcile,
	}
	for _, group := range [][]string{
		protocol.NetworkCapabilities[:],
		protocol.BuildCapabilities[:],
		protocol.VolumeCapabilities[:],
		protocol.DatabaseCapabilities[:],
		protocol.StackCapabilities[:],
		protocol.ExecCapabilities[:],
	} {
		capabilities = append(capabilities, group...)
	}
	return capabilities
}

// lane is one queue of commands with the executor that runs them in order.
type lane struct {
	queue    chan laneCommand
	executor *Executor
}

type laneCommand struct {
	command  *controlv1.Command
	accepted bool
}

// Connect holds one Flux connection until ctx ends, Flux sends a shutdown
// hint, the credential needs a refresh, or the connection fails. A nil error
// means Sentinel should connect again.
func (a *Agent) Connect(ctx context.Context, assignment *Assignment) error {
	var tlsConfig config.ControlTLSConfig
	if a.node.ControlTLS != nil {
		tlsConfig = *a.node.ControlTLS
	}
	// The installed version can change at runtime through trust.bundle.update.v1.
	trustVersion := trust.InstalledVersion(tlsConfig)
	if assignment.TrustBundleVersion != trustVersion {
		return ErrTrustBundleVersionMismatch
	}
	transport, err := TransportFromURL(assignment.FluxURL, tlsConfig.AllowPlaintext)
	if err != nil {
		return err
	}
	conn, err := ConnectEndpoint(ctx, assignment.FluxURL, tlsConfig)
	if ctx.Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return nil
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	outgoing := make(chan *controlv1.AgentMessage, 32)
	closed := make(chan struct{})
	closeOutbox := sync.OnceFunc(func() { close(closed) })
	defer closeOutbox()
	out := &Outbox{messages: outgoing, closed: closed}

	workloads := a.features.Workloads
	var generation uint64
	var setHash string
	if workloads != nil {
		workloads.ConnectionChanged()
		generation, setHash = workloads.ReportedState()
	}
	out.Send(&controlv1.AgentMessage{Message: &controlv1.AgentMessage_Hello{Hello: &controlv1.Hello{
		ServerId:           assignment.ServerID,
		SentinelVersion:    a.node.Version,
		ProtocolMin:        assignment.ProtocolMin,
		ProtocolMax:        assignment.ProtocolMax,
		Capabilities:       HelloCapabilities(),
		BootId:             host.BootID(),
		TrustBundleVersion: trustVersion,
		WorkloadGeneration: generation,
		WorkloadSetHash:    setHash,
	}}})
	if !validMetadataValue("Bearer " + assignment.Credential) {
		return ErrInvalidCredential
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	streamCtx = metadata.AppendToOutgoingContext(streamCtx, "authorization", "Bearer "+assignment.Credential)
	stream, err := controlv1.NewAgentClient(conn).Stream(streamCtx,
		grpc.MaxCallRecvMsgSize(messageLimit), grpc.MaxCallSendMsgSize(messageLimit))
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return ErrHandshake
	}
	go func() {
		for {
			select {
			case message := <-outgoing:
				if stream.Send(message) != nil {
					cancelStream()
					return
				}
			case <-streamCtx.Done():
				return
			}
		}
	}()
	inbound := make(chan *controlv1.ControlMessage)
	inboundErr := make(chan error, 1)
	go func() {
		for {
			message, err := stream.Recv()
			if err != nil {
				inboundErr <- err
				return
			}
			select {
			case inbound <- message:
			case <-streamCtx.Done():
				return
			}
		}
	}()

	var welcome *controlv1.Welcome
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(connectTimeout):
		return ErrHandshake
	case <-inboundErr:
		return ErrHandshake
	case message := <-inbound:
		welcome = message.GetWelcome()
	}
	if welcome == nil || welcome.GetProtocolVersion() < assignment.ProtocolMin ||
		welcome.GetProtocolVersion() > assignment.ProtocolMax || welcome.GetConnectionId() == "" {
		return ErrHandshake
	}
	slog.Info("Sentinel connected to Flux", "connection_id", welcome.GetConnectionId(),
		"protocol_version", welcome.GetProtocolVersion(), "transport", transport.String())
	defer setFluxLink(FluxLink{Conn: conn, Credential: assignment.Credential})()

	interval := time.Duration(min(max(welcome.GetHeartbeatIntervalSeconds(), 10), 120)) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	refresh := time.NewTimer(CredentialRefreshDelay(assignment.CredentialExpiresAt, time.Now()))
	defer refresh.Stop()
	accepted := func(capability string) bool {
		return slices.Contains(welcome.GetAcceptedCapabilities(), capability)
	}

	terminal := a.features.Terminal
	if terminal != nil && accepted(protocol.CapabilityWorkloadTerminal) {
		defer terminal.Attach(out)()
	} else {
		terminal = nil
	}
	// The process event watcher sends RuntimeChanged on this connection
	// while it is open.
	if a.features.RuntimeEvents != nil {
		defer a.features.RuntimeEvents.Attach(out)()
	}
	// Commands run beside this loop, so it keeps sending heartbeats while a
	// long command runs. Read-only commands have a lane of their own.
	serial := lane{queue: make(chan laneCommand, commandQueue), executor: a.node.Commands}
	read := lane{queue: make(chan laneCommand, commandQueue), executor: a.read}
	go RunCommands(serial.queue, serial.executor, out)
	go RunCommands(read.queue, read.executor, out)
	defer close(serial.queue)
	defer close(read.queue)
	// Runs first: a lane that finishes its command sees the closed
	// connection before it takes the next one.
	defer closeOutbox()
	if workloads != nil && accepted(protocol.CapabilityWorkloadReconcile) {
		go sendWorkloadStatuses(workloads, out)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-refresh.C:
			slog.Info("Sentinel is refreshing its Flux credential")
			return nil
		case <-ticker.C:
			generation, setHash := uint64(0), ""
			if workloads != nil {
				generation, setHash = workloads.ReportedState()
			}
			if !out.Send(&controlv1.AgentMessage{Message: &controlv1.AgentMessage_Heartbeat{Heartbeat: &controlv1.Heartbeat{
				ConnectionId:       welcome.GetConnectionId(),
				SentAtUnixMs:       host.NowMillis(),
				WorkloadGeneration: generation,
				WorkloadSetHash:    setHash,
			}}}) {
				return ErrConnection
			}
		case <-inboundErr:
			return ErrConnection
		case <-streamCtx.Done():
			return ErrConnection
		case message := <-inbound:
			switch m := message.GetMessage().(type) {
			case *controlv1.ControlMessage_ShutdownHint:
				return nil
			case *controlv1.ControlMessage_EventAck:
				if workloads != nil {
					workloads.Acknowledge(m.EventAck.GetEventId())
				}
			case *controlv1.ControlMessage_TerminalInput:
				if terminal != nil {
					terminal.Input(m.TerminalInput)
				}
			case *controlv1.ControlMessage_Command:
				command := m.Command
				target := serial
				if read.executor.ReadOnly(command.GetCommandType()) {
					target = read
				}
				select {
				case target.queue <- laneCommand{command: command, accepted: accepted(command.GetCommandType())}:
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}

// RunCommands executes the commands of one lane in order and sends their
// results. It stops when the connection closes; a command that already
// started still finishes and is journaled, so a redelivery returns its
// stored result.
func RunCommands(queue <-chan laneCommand, executor *Executor, out *Outbox) {
	for item := range queue {
		execution := executor.Execute(item.command, item.accepted)
		if execution.Accepted && !out.Send(&controlv1.AgentMessage{Message: &controlv1.AgentMessage_CommandAccepted{
			CommandAccepted: &controlv1.CommandAccepted{
				CommandId:        item.command.GetCommandId(),
				AcceptedAtUnixMs: host.NowMillis(),
			},
		}}) {
			return
		}
		if !out.Send(&controlv1.AgentMessage{Message: &controlv1.AgentMessage_CommandResult{CommandResult: execution.Result}}) {
			return
		}
	}
}

// sendWorkloadStatuses sends the statuses that Flux did not acknowledge, at
// once after a change and again until Flux acknowledges them.
func sendWorkloadStatuses(workloads WorkloadState, out *Outbox) {
	changed := workloads.StatusChanged()
	for {
		for _, status := range workloads.Unreported() {
			if !out.Send(&controlv1.AgentMessage{Message: &controlv1.AgentMessage_WorkloadStatus{WorkloadStatus: status}}) {
				return
			}
		}
		select {
		case <-changed:
		case <-time.After(statusResendInterval):
		case <-out.Closed():
			return
		}
	}
}

// CredentialRefreshDelay is the time until 60 s before the credential
// expires, at least 1 s.
func CredentialRefreshDelay(expiresAt, now time.Time) time.Duration {
	return max(expiresAt.Add(-60*time.Second).Sub(now), time.Second)
}

// ConnectEndpoint opens a gRPC connection to Flux and waits until it is
// ready. TLS trusts only the CA bundle of the control TLS configuration,
// read again on each connection so an installed trust bundle update applies
// without a restart.
func ConnectEndpoint(ctx context.Context, u *url.URL, tlsConfig config.ControlTLSConfig) (*grpc.ClientConn, error) {
	transport, err := TransportFromURL(u, tlsConfig.AllowPlaintext)
	if err != nil {
		return nil, err
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, ErrInvalidEndpoint
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	creds := insecure.NewCredentials()
	if transport == FluxTLS {
		ca, err := os.ReadFile(tlsConfig.CaPath)
		if err != nil || len(ca) == 0 {
			return nil, ErrMissingCA
		}
		pool, err := caPool(ca)
		if err != nil {
			return nil, err
		}
		creds = credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: hostname, MinVersion: tls.VersionTLS12})
	}
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(hostname, port),
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(messageLimit), grpc.MaxCallSendMsgSize(messageLimit)))
	if err != nil {
		return nil, ErrInvalidEndpoint
	}
	waitCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	conn.Connect()
	for state := conn.GetState(); state != connectivity.Ready; state = conn.GetState() {
		if state == connectivity.TransientFailure || state == connectivity.Shutdown || !conn.WaitForStateChange(waitCtx, state) {
			conn.Close()
			return nil, ErrConnection
		}
	}
	return conn, nil
}

// caPool reads the certificates of a PEM bundle like rustls_pemfile::certs.
// Every certificate must parse with nothing after it.
func caPool(bundle []byte) (*x509.CertPool, error) {
	certificates, err := trust.PEMCertificates(string(bundle))
	if err != nil || len(certificates) == 0 {
		return nil, ErrInvalidCA
	}
	pool := x509.NewCertPool()
	for _, der := range certificates {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrInvalidCA
		}
		pool.AddCert(certificate)
	}
	return pool, nil
}

// validMetadataValue reports whether value is a valid gRPC header value:
// visible ASCII, space and tab.
func validMetadataValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}
