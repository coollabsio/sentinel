package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
	"github.com/coollabsio/sentinel/internal/store"
)

// Handler runs one command type.
type Handler struct {
	// Type is the command type, which is also its capability.
	Type string
	// Journaled commands replay their stored result when Flux sends the same
	// command ID again. Commands that are polled, idempotent per transfer, or
	// carry secrets are not journaled.
	Journaled bool
	// ReadOnly commands run in the read lane, beside the serial lane.
	ReadOnly bool
	// Validate checks the payload. It returns ErrWrongPayload when the
	// command has no payload of this type.
	Validate func(cmd *controlv1.Command) error
	// NamesRefusal sends the error of Validate to Flux when the command is
	// refused, so the user can fix the value. Deploys and lifecycle actions
	// set it.
	NamesRefusal bool
	// FailureCode is the error code of a Run that fails with a plain error.
	FailureCode string
	// Run executes a validated command. It sets result.Payload when it
	// succeeds. A *CommandError keeps its own code.
	Run func(ctx context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error
}

// ErrWrongPayload is the Validate error of a command whose payload belongs
// to another command type.
var ErrWrongPayload = errors.New("the command payload does not match its type")

// CommandError is a failure with its own error code.
type CommandError struct {
	Code    string
	Message string
}

func (e *CommandError) Error() string { return e.Message }

// Fail is a failure of Run with code instead of the handler's FailureCode.
func Fail(code, message string) error { return &CommandError{Code: code, Message: message} }

// Execution is the outcome of one command. Accepted commands get a
// CommandAccepted before their result.
type Execution struct {
	Accepted bool
	Result   *controlv1.CommandResult
}

// Executor validates, journals and runs commands. Each lane has one; they
// share the journal and the handlers.
type Executor struct {
	mu       sync.Mutex
	journal  *store.CommandJournal
	handlers map[string]*Handler
	// refusers are the handlers that name a refused field, in order.
	refusers []*Handler
}

// NewExecutor builds an executor. Two handlers of one type panic.
func NewExecutor(journal *store.CommandJournal, handlers []Handler) *Executor {
	e := &Executor{journal: journal, handlers: make(map[string]*Handler, len(handlers))}
	for i := range handlers {
		h := &handlers[i]
		if _, dup := e.handlers[h.Type]; dup {
			panic(fmt.Sprintf("control: two handlers for %s", h.Type))
		}
		e.handlers[h.Type] = h
		if h.NamesRefusal {
			e.refusers = append(e.refusers, h)
		}
	}
	return e
}

// Exclusive runs fn while no command of this executor runs.
func (e *Executor) Exclusive(fn func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn()
}

// ReadOnly reports whether commandType runs in the read lane.
func (e *Executor) ReadOnly(commandType string) bool {
	h := e.handlers[commandType]
	return h != nil && h.ReadOnly
}

// Execute runs cmd. capabilityAccepted is whether Flux accepted the
// capability of its type on this connection.
func (e *Executor) Execute(cmd *controlv1.Command, capabilityAccepted bool) Execution {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.execute(cmd, capabilityAccepted)
}

func (e *Executor) execute(cmd *controlv1.Command, capabilityAccepted bool) Execution {
	id := cmd.GetCommandId()
	handler := e.handlers[cmd.GetCommandType()]
	journaled := handler == nil || handler.Journaled
	request := JournalRequest(cmd)
	if journaled {
		state, stored, err := e.journal.Lookup(id, request)
		if execution, done := known(id, state, stored, err); done {
			return execution
		}
	}

	var validation error = ErrWrongPayload
	if handler != nil {
		validation = handler.Validate(cmd)
	}
	validPayload := validation == nil
	accepted := !(id == "" || handler == nil || cmd.GetPayloadVersion() != 1 ||
		cmd.GetExpiresAtUnixMs() <= host.NowMillis() || !capabilityAccepted) && validPayload
	if !accepted {
		message := "Command is invalid or expired."
		if !validPayload {
			// The refusal follows the payload, not the type, as in Rust.
			for _, refuser := range e.refusers {
				if err := refuser.Validate(cmd); err != nil && !errors.Is(err, ErrWrongPayload) {
					message = err.Error()
					break
				}
			}
		}
		return Execution{Result: failed(id, "invalid_command", message)}
	}

	if journaled {
		state, stored, err := e.journal.Start(id, request, host.NowMillis())
		if execution, done := known(id, state, stored, err); done {
			return execution
		}
	}

	result := &controlv1.CommandResult{
		EventId:   id + ":result",
		CommandId: id,
		Status:    controlv1.CommandStatus_COMMAND_STATUS_SUCCEEDED,
	}
	if err := handler.Run(context.Background(), cmd, result); err != nil {
		code := handler.FailureCode
		var commandErr *CommandError
		if errors.As(err, &commandErr) {
			code = commandErr.Code
		}
		result = failed(id, code, err.Error())
	}
	result.ObservedAtUnixMs = host.NowMillis()

	if journaled {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(result)
		if err == nil {
			err = e.journal.Finish(id, encoded, host.NowMillis())
		}
		if err != nil {
			slog.Warn("could not persist command result", "error", err, "command_id", id)
		}
	}
	return Execution{Accepted: true, Result: result}
}

// known turns what the journal knows about a command into its execution.
// done is false when the command is new.
func known(id string, state store.CommandState, stored []byte, err error) (Execution, bool) {
	if err != nil {
		return Execution{Result: failed(id, "command_journal_unavailable", "The durable command journal is unavailable.")}, true
	}
	switch state {
	case store.CommandCompleted:
		result := &controlv1.CommandResult{}
		if proto.Unmarshal(stored, result) != nil {
			return Execution{Result: failed(id, "command_journal_corrupt", "The stored command result is invalid.")}, true
		}
		return Execution{Accepted: true, Result: result}, true
	case store.CommandConflict:
		return Execution{Result: failed(id, "command_id_conflict", "Command ID was already used for another request.")}, true
	case store.CommandInterrupted:
		return Execution{Accepted: true, Result: failed(id, "command_interrupted", "The prior execution was interrupted and was not repeated.")}, true
	}
	return Execution{}, false
}

func failed(id, code, message string) *controlv1.CommandResult {
	return &controlv1.CommandResult{
		EventId:          id + ":result",
		CommandId:        id,
		Status:           controlv1.CommandStatus_COMMAND_STATUS_FAILED,
		ObservedAtUnixMs: host.NowMillis(),
		Payload: &controlv1.CommandResult_Error{Error: &controlv1.CommandError{
			Code:    code,
			Message: message,
		}},
	}
}

// JournalRequest is the request the journal compares: the command without
// its dispatch timestamps. Unknown fields are dropped, as prost drops them,
// and maps are encoded in key order.
func JournalRequest(cmd *controlv1.Command) []byte {
	request := proto.Clone(cmd).(*controlv1.Command)
	request.CreatedAtUnixMs = 0
	request.ExpiresAtUnixMs = 0
	discardUnknown(request.ProtoReflect())
	encoded, _ := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	return encoded
}

func discardUnknown(m protoreflect.Message) {
	m.SetUnknown(nil)
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() && fd.Message() != nil:
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				discardUnknown(list.Get(i).Message())
			}
		case fd.IsMap() && fd.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, value protoreflect.Value) bool {
				discardUnknown(value.Message())
				return true
			})
		case fd.Message() != nil && !fd.IsList() && !fd.IsMap():
			discardUnknown(v.Message())
		}
		return true
	})
}
