package flux

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"
	"uuid"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	handshakeTimeout = 10 * time.Second
	// MaxMessageBytes is the gRPC message limit in both directions.
	MaxMessageBytes = 16 * 1024 * 1024
	// The size of a DownloadChunk.
	downloadChunkBytes       = 1024 * 1024
	heartbeatIntervalSeconds = 30
	streamQueue              = 32
)

// AgentService is the gRPC service that Sentinels connect to.
type AgentService struct {
	v1.UnimplementedAgentServer
	verifier  *CredentialVerifier
	registry  *ConnectionRegistry
	reporter  *EventReporter
	transport string
}

// NewAgentService serves Sentinels; transport ("tls" or "plaintext") is
// reported to Coolify.
func NewAgentService(verifier *CredentialVerifier, registry *ConnectionRegistry, reporter *EventReporter, transport string) *AgentService {
	return &AgentService{verifier: verifier, registry: registry, reporter: reporter, transport: transport}
}

func (s *AgentService) authenticate(md metadata.MD) (CredentialClaims, error) {
	credential, ok := bearerToken(md)
	if !ok {
		return CredentialClaims{}, status.Error(codes.Unauthenticated, "missing credential")
	}
	claims, err := s.verifier.Verify(credential)
	if err != nil || s.registry.IsRevoked(claims.Subject, claims.IssuedAt) {
		return CredentialClaims{}, status.Error(codes.Unauthenticated, "invalid credential")
	}
	return claims, nil
}

func bearerToken(md metadata.MD) (string, bool) {
	values := md.Get("authorization")
	if len(values) == 0 {
		return "", false
	}
	return strings.CutPrefix(values[0], "Bearer ")
}

// Download serves a transfer one time to the Node that it names (decision
// 0034). A transfer of another Node is "not found", so a Node learns nothing
// about the transfers of other Nodes.
func (s *AgentService) Download(request *v1.DownloadRequest, stream grpc.ServerStreamingServer[v1.DownloadChunk]) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	claims, err := s.authenticate(md)
	if err != nil {
		return err
	}
	if !slices.Contains(claims.Capabilities, protocol.CapabilityDatabaseImport) && !slices.Contains(claims.Capabilities, protocol.CapabilityVolumeImport) {
		return status.Error(codes.PermissionDenied, "the credential does not grant downloads")
	}
	found, ok := s.registry.Transfers().take(request.TransferId, claims.Subject)
	if !ok {
		return status.Error(codes.NotFound, "the transfer does not exist")
	}
	file, err := os.Open(found.path)
	if err != nil {
		return status.Error(codes.NotFound, "the transfer does not exist")
	}
	defer file.Close()
	slog.Info("a file transfer started", "transfer_id", request.TransferId, "server_id", claims.Subject)
	return sendFile(io.LimitReader(file, int64(min(found.sizeBytes, uint64(1<<63-1)))), stream)
}

// sendFile sends the file in chunks. It stops when the stream ends.
func sendFile(file io.Reader, stream grpc.ServerStreamingServer[v1.DownloadChunk]) error {
	for {
		data := make([]byte, downloadChunkBytes)
		read, err := file.Read(data)
		if read > 0 {
			if sendErr := stream.Send(&v1.DownloadChunk{Data: data[:read]}); sendErr != nil {
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return status.Error(codes.Internal, "the file could not be read")
		}
	}
}

type inbound struct {
	message *v1.AgentMessage
	err     error
}

// Stream is the control stream of one Sentinel.
func (s *AgentService) Stream(stream grpc.BidiStreamingServer[v1.AgentMessage, v1.ControlMessage]) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	claims, err := s.authenticate(md)
	if err != nil {
		return err
	}
	// The reader hands over each message and always the end of the stream.
	// `ended` is buffered, so a reset that also cancels the stream context is
	// never lost, and the connection ends at once as in the Rust Flux.
	messages := make(chan *v1.AgentMessage)
	ended := make(chan error, 1)
	go func() {
		for {
			message, err := stream.Recv()
			if err != nil {
				ended <- err
				return
			}
			select {
			case messages <- message:
			case <-stream.Context().Done():
				ended <- stream.Context().Err()
				return
			}
		}
	}()
	var first inbound
	select {
	case first.message = <-messages:
	case first.err = <-ended:
	case <-time.After(handshakeTimeout):
		return status.Error(codes.DeadlineExceeded, "Hello timeout")
	}
	if errors.Is(first.err, io.EOF) {
		return status.Error(codes.InvalidArgument, "Hello is required")
	}
	if first.err != nil {
		return status.Error(codes.InvalidArgument, "invalid first message")
	}
	hello := first.message.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "Hello must be the first message")
	}
	negotiated, err := Negotiate(claims, hello)
	if err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	connectionID := uuid.New().String()
	outbound := NewOutbound(streamQueue)
	s.registry.Insert(hello.ServerId, connectionID, outbound, negotiated.ProtocolVersion, negotiated.Capabilities)
	_ = outbound.trySend(&v1.ControlMessage{Message: &v1.ControlMessage_Welcome{Welcome: &v1.Welcome{
		ConnectionId:             connectionID,
		ProtocolVersion:          negotiated.ProtocolVersion,
		HeartbeatIntervalSeconds: heartbeatIntervalSeconds,
		AcceptedCapabilities:     negotiated.Capabilities,
		ServerTimeUnixMs:         NowMillis(),
	}}})
	reconciles := slices.Contains(negotiated.Capabilities, protocol.CapabilityWorkloadReconcile)
	var helloSet *WorkloadSetState
	if reconciles {
		helloSet = &WorkloadSetState{Generation: hello.WorkloadGeneration, SetHash: hello.WorkloadSetHash}
	}
	s.reporter.Connected(ConnectedEvent{
		ServerID:           hello.ServerId,
		ConnectionID:       connectionID,
		SentinelVersion:    hello.SentinelVersion,
		ProtocolVersion:    negotiated.ProtocolVersion,
		TrustBundleVersion: hello.TrustBundleVersion,
		Transport:          s.transport,
		Capabilities:       negotiated.Capabilities,
	}, helloSet)

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		writeStream(stream, outbound)
	}()
	connection := streamConnection{
		service:      s,
		serverID:     hello.ServerId,
		connectionID: connectionID,
		outbound:     outbound,
		reconciles:   reconciles,
	}
	// Whole seconds from now, as the Rust Flux counts them.
	connection.serve(messages, ended, time.Duration(max(claims.ExpiresAt-NowMillis()/1000, 0))*time.Second)
	s.registry.Remove(hello.ServerId, connectionID)
	s.reporter.Disconnected(hello.ServerId, connectionID)
	outbound.Close()
	<-writerDone
	return nil
}

// writeStream sends the queued messages until the queue is closed and
// drained, or the stream fails.
func writeStream(stream grpc.BidiStreamingServer[v1.AgentMessage, v1.ControlMessage], outbound *Outbound) {
	defer outbound.Close()
	for {
		select {
		case message := <-outbound.queue:
			if stream.Send(message) != nil {
				return
			}
		case <-outbound.closedSig:
			for {
				select {
				case message := <-outbound.queue:
					if stream.Send(message) != nil {
						return
					}
				default:
					return
				}
			}
		}
	}
}

type streamConnection struct {
	service      *AgentService
	serverID     string
	connectionID string
	outbound     *Outbound
	reconciles   bool
}

func (c *streamConnection) ack(eventID string) bool {
	return c.outbound.send(&v1.ControlMessage{Message: &v1.ControlMessage_EventAck{EventAck: &v1.EventAck{EventId: eventID}}}, time.Duration(1<<63-1))
}

// serve handles the messages of the stream until it ends, a heartbeat is
// late, or the credential expires.
func (c *streamConnection) serve(messages <-chan *v1.AgentMessage, ended <-chan error, credentialLifetime time.Duration) {
	credentialExpiry := time.NewTimer(max(credentialLifetime, 0))
	defer credentialExpiry.Stop()
	heartbeatTimeout := 3 * heartbeatIntervalSeconds * time.Second
	for {
		timeout := time.NewTimer(heartbeatTimeout)
		var received *v1.AgentMessage
		select {
		case <-credentialExpiry.C:
			timeout.Stop()
			return
		case <-timeout.C:
			return
		case <-ended:
			timeout.Stop()
			return
		case received = <-messages:
			timeout.Stop()
		}
		if !c.handle(received) {
			return
		}
	}
}

// handle reports whether the stream goes on.
func (c *streamConnection) handle(message *v1.AgentMessage) bool {
	registry, reporter := c.service.registry, c.service.reporter
	switch payload := message.Message.(type) {
	case *v1.AgentMessage_Heartbeat:
		heartbeat := payload.Heartbeat
		if heartbeat.ConnectionId != c.connectionID {
			return false
		}
		if !registry.Heartbeat(c.serverID, c.connectionID) {
			return false
		}
		var set *WorkloadSetState
		if c.reconciles {
			set = &WorkloadSetState{Generation: heartbeat.WorkloadGeneration, SetHash: heartbeat.WorkloadSetHash}
		}
		reporter.Heartbeat(c.serverID, c.connectionID, NowMillis(), set)
	case *v1.AgentMessage_CommandAccepted:
	case *v1.AgentMessage_TerminalOutput:
		registry.Terminals().Deliver(c.serverID, payload.TerminalOutput)
	case *v1.AgentMessage_CommandResult:
		registry.Complete(c.serverID, payload.CommandResult)
	case *v1.AgentMessage_RuntimeChanged:
		changed := payload.RuntimeChanged
		reporter.RuntimeChanged(c.serverID, c.connectionID, changed.EventId, changed.ObservedAtUnixMs)
		return c.ack(changed.EventId)
	case *v1.AgentMessage_WorkloadStatus:
		// Acknowledged only after Coolify stored it, so Sentinel sends it
		// again after a failure.
		if c.reconciles && reporter.WorkloadStatus(c.serverID, c.connectionID, payload.WorkloadStatus) {
			return c.ack(payload.WorkloadStatus.EventId)
		}
	case *v1.AgentMessage_Hello:
		return false
	case nil:
		// A message type that a newer Sentinel sends and this Flux does not
		// know decodes as nil; skip it instead of dropping the connection.
	}
	return true
}
