package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// ParsePodmanContainers parses `podman ps --all --no-trunc --format json`.
// The errors are messages for Flux.
func ParsePodmanContainers(output []byte) ([]*controlv1.ContainerObservation, error) {
	var values []any
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.UseNumber()
	invalid := !utf8.Valid(output) || decoder.Decode(&values) != nil || values == nil && !isJSONArray(output)
	if _, err := decoder.Token(); !invalid && err != io.EOF {
		invalid = true
	}
	if invalid {
		return nil, errors.New("Podman returned invalid container data.")
	}
	if len(values) > 10_000 {
		return nil, errors.New("Podman returned too many containers.")
	}
	containers := make([]*controlv1.ContainerObservation, 0, len(values))
	for _, value := range values {
		object, _ := value.(map[string]any)
		runtimeID, ok := stringField(object, "Id", "ID")
		if !ok || runtimeID == "" {
			return nil, errors.New("Podman returned a container without an ID.")
		}
		name, ok := "", false
		if names, isArray := object["Names"].([]any); isArray && len(names) > 0 {
			name, ok = names[0].(string)
		}
		if !ok {
			name, ok = stringField(object, "Name")
		}
		if !ok || name == "" {
			return nil, errors.New("Podman returned a container without a name.")
		}
		image, ok := stringField(object, "Image")
		if !ok || image == "" {
			return nil, errors.New("Podman returned a container without an image.")
		}
		state, ok := stringField(object, "State")
		if !ok || state == "" {
			return nil, errors.New("Podman returned a container without a state.")
		}
		labels := map[string]string{}
		if raw, isObject := object["Labels"].(map[string]any); isObject {
			for key, value := range raw {
				if text, isString := value.(string); isString {
					labels[key] = text
				}
			}
		}
		var ports []*controlv1.ContainerPort
		if raw, isArray := object["Ports"].([]any); isArray {
			for _, port := range raw {
				portObject, _ := port.(map[string]any)
				if parsed := containerPort(portObject); parsed != nil {
					ports = append(ports, parsed)
				}
			}
		}
		observation := &controlv1.ContainerObservation{
			RuntimeId:       runtimeID,
			Name:            name,
			Image:           image,
			State:           state,
			HealthStatus:    containerHealth(object),
			Ports:           ports,
			Labels:          labels,
			CreatedAtUnixMs: unixMillis(object, "Created"),
			StartedAtUnixMs: unixMillis(object, "StartedAt"),
			ExitCode:        containerExitCode(object, state),
		}
		if restarts, ok := asU64(object["Restarts"]); ok && restarts <= 0xFFFFFFFF {
			value := uint32(restarts)
			observation.RestartCount = &value
		}
		containers = append(containers, observation)
	}
	return containers, nil
}

func isJSONArray(output []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(output, " \t\r\n"), []byte("["))
}

// containerHealth reads the health check state: `Health`, `HealthStatus`,
// or the "(healthy)" suffix of `Status` that Podman 6 reports.
func containerHealth(object map[string]any) *string {
	for _, name := range []string{"Health", "HealthStatus", "Status"} {
		text, ok := object[name].(string)
		if !ok {
			continue
		}
		field := asciiLower(strings.TrimSpace(text))
		health := field
		if rest, ok := strings.CutSuffix(field, ")"); ok {
			if i := strings.LastIndex(rest, "("); i >= 0 {
				suffix := rest[i+1:]
				for strings.HasPrefix(suffix, "health:") {
					suffix = suffix[len("health:"):]
				}
				health = strings.TrimSpace(suffix)
			}
		}
		switch health {
		case "starting", "healthy", "unhealthy":
			return &health
		}
	}
	return nil
}

// containerExitCode counts only for a container that is not running: Podman
// reports ExitCode 0 for a container that never exited.
func containerExitCode(object map[string]any, state string) *int32 {
	exited := state == "exited" || state == "stopped"
	if flag, ok := object["Exited"].(bool); ok && flag {
		exited = true
	}
	if !exited {
		return nil
	}
	code, ok := asI64(object["ExitCode"])
	if !ok || code < -1<<31 || code > 1<<31-1 {
		return nil
	}
	value := int32(code)
	return &value
}

func containerPort(object map[string]any) *controlv1.ContainerPort {
	raw, present := firstPresent(object, "container_port", "ContainerPort")
	if !present {
		return nil
	}
	containerPort, ok := asU64(raw)
	if !ok || containerPort > 0xFFFFFFFF {
		return nil
	}
	port := &controlv1.ContainerPort{ContainerPort: uint32(containerPort), Protocol: "tcp"}
	if hostIP, ok := stringField(object, "host_ip", "HostIp"); ok {
		port.HostIp = &hostIP
	}
	if raw, present := firstPresent(object, "host_port", "HostPort"); present {
		if hostPort, ok := asU64(raw); ok && hostPort <= 0xFFFFFFFF {
			value := uint32(hostPort)
			port.HostPort = &value
		}
	}
	if protocol, ok := stringField(object, "protocol", "Protocol"); ok {
		port.Protocol = protocol
	}
	return port
}

func unixMillis(object map[string]any, name string) *int64 {
	seconds, ok := asI64(object[name])
	if !ok {
		return nil
	}
	millis := seconds * 1_000
	if seconds != 0 && millis/1_000 != seconds || millis <= 0 {
		return nil
	}
	return &millis
}

// stringField is the first of names that holds a string.
func stringField(object map[string]any, names ...string) (string, bool) {
	for _, name := range names {
		if text, ok := object[name].(string); ok {
			return text, true
		}
	}
	return "", false
}

// firstPresent is the value of the first of names that object has, as
// serde's `get(a).or_else(|| get(b))`.
func firstPresent(object map[string]any, names ...string) (any, bool) {
	for _, name := range names {
		if value, ok := object[name]; ok {
			return value, true
		}
	}
	return nil, false
}

// asU64 is serde_json's Value::as_u64: a JSON integer in the u64 range.
func asU64(value any) (uint64, bool) {
	number, ok := value.(json.Number)
	if !ok || !isJSONInteger(string(number)) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(number), 10, 64)
	return v, err == nil
}

// asI64 is serde_json's Value::as_i64: a JSON integer in the i64 range.
func asI64(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok || !isJSONInteger(string(number)) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(number), 10, 64)
	return v, err == nil
}

// isJSONInteger is true for a number that serde_json stores as an integer:
// no fraction, no exponent, and not "-0".
func isJSONInteger(number string) bool {
	return !strings.ContainsAny(number, ".eE") && number != "-0"
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// ValidLocalImage reports whether image is "localhost/<repository>:<tag>".
func ValidLocalImage(image string) bool {
	target, ok := strings.CutPrefix(image, LocalImagePrefix)
	if !ok || target == "" || target[0] == '-' || len(target) > 2_048 || !strings.Contains(target, ":") {
		return false
	}
	for i := 0; i < len(target); i++ {
		if c := target[i]; !isASCIIAlphanumeric(c) && !strings.ContainsRune("._-/:", rune(c)) {
			return false
		}
	}
	return true
}

// ImageID is "sha256:<id>" of a local image, or "" when Podman does not know
// it.
func ImageID(podman, image string) string {
	output, err := OutputWithTimeout(exec.Command(podman, "image", "inspect", "--format", "{{.Id}}", image), PodmanQueryTimeout)
	if err != nil {
		return ""
	}
	id := TrimmedLossy(output.Stdout)
	if !output.Success || id == "" {
		return ""
	}
	return "sha256:" + id
}
