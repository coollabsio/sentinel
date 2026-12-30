package protocol

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const redacted = "[redacted]"

// Fields that hold credentials, presigned URLs, secret values or file
// contents, by message. The Rust protocol crate hid the same fields from its
// Debug output.
var redactedFields = map[protoreflect.FullName][]protoreflect.Name{
	"coolify.sentinel.control.v1.ImageBuildRequest": {
		"git_https_token", "git_ssh_private_key", "push_password", "image_password",
		"build_args", "build_secrets", "dockerfile_content",
	},
	"coolify.sentinel.control.v1.WorkloadDeployRequest":       {"registry_password"},
	"coolify.sentinel.control.v1.WorkloadEnvironmentVariable": {"value"},
	"coolify.sentinel.control.v1.WorkloadSecret":              {"value"},
	"coolify.sentinel.control.v1.WorkloadFile":                {"content"},
	"coolify.sentinel.control.v1.IngressRoute":                {"basic_auth_password_hash", "sticky_session_secret"},
	"coolify.sentinel.control.v1.IngressHeader":               {"value"},
	"coolify.sentinel.control.v1.ImageServeRequest":           {"secret"},
	"coolify.sentinel.control.v1.ImageFetchRequest":           {"secret"},
	"coolify.sentinel.control.v1.VolumeBackupPartUrl":         {"url"},
	"coolify.sentinel.control.v1.DatabaseRestoreRequest":      {"url"},
	"coolify.sentinel.control.v1.VolumeRestoreRequest":        {"url"},
	"coolify.sentinel.control.v1.DatabaseImportInspectResult": {"head"},
}

// Redact returns a copy of message, at any depth, with every secret replaced
// by "[redacted]". Generated messages print every field, so log the copy,
// never the message itself.
func Redact(message proto.Message) proto.Message {
	if message == nil {
		return nil
	}
	clone := proto.Clone(message)
	redactMessage(clone.ProtoReflect())
	return clone
}

func redactMessage(message protoreflect.Message) {
	fields := message.Descriptor().Fields()
	for _, name := range redactedFields[message.Descriptor().FullName()] {
		redactField(message, fields.ByName(name))
	}
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsMap():
			if field.MapValue().Message() != nil {
				value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
					redactMessage(entry.Message())
					return true
				})
			}
		case field.IsList():
			if field.Message() != nil {
				list := value.List()
				for i := range list.Len() {
					redactMessage(list.Get(i).Message())
				}
			}
		case field.Message() != nil:
			redactMessage(value.Message())
		}
		return true
	})
}

func redactField(message protoreflect.Message, field protoreflect.FieldDescriptor) {
	if !message.Has(field) {
		return
	}
	switch {
	case field.IsMap():
		entries := message.Mutable(field).Map()
		var keys []protoreflect.MapKey
		entries.Range(func(key protoreflect.MapKey, _ protoreflect.Value) bool {
			keys = append(keys, key)
			return true
		})
		for _, key := range keys {
			entries.Set(key, protoreflect.ValueOfString(redacted))
		}
	case field.Kind() == protoreflect.BytesKind:
		message.Set(field, protoreflect.ValueOfBytes([]byte(redacted)))
	default:
		message.Set(field, protoreflect.ValueOfString(redacted))
	}
}
