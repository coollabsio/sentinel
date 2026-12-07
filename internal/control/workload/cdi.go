package workload

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The NVIDIA GPUs of the Node, from the CDI specs that Podman reads
// (`workload.gpu.v1`, decision 0032 of Coolify). The admin generates the spec
// with `nvidia-ctk cdi generate`. A spec that does not parse adds no device.
const (
	gpuKind         = "nvidia.com/gpu"
	maxSpecBytes    = 4 * 1024 * 1024
	maxSpecFiles    = 64
	maxCDIDevices   = 16
	gpuDevicePrefix = gpuKind + "="
)

var specDirectories = []string{"etc/cdi", "var/run/cdi"}

// gpuInventory is the CDI devices of the kind nvidia.com/gpu and a one-line
// result.
type gpuInventory struct {
	// devices are full names, `nvidia.com/gpu=<name>`, sorted and unique.
	devices []string
	check   string
}

// inventory reads the specs below root (`/` on a Node).
func inventory(root string) gpuInventory {
	devices := map[string]bool{}
	var foundIn, problems []string
	for _, directory := range specDirectories {
		display := "/" + directory
		entries, err := os.ReadDir(filepath.Join(root, directory))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil && entries == nil {
			problems = append(problems, fmt.Sprintf("Could not read %s: %s.", display, ioErrorKind(err)))
			continue
		}
		var files []string
		for _, entry := range entries {
			if extension(entry.Name()) == "yaml" || extension(entry.Name()) == "yml" || extension(entry.Name()) == "json" {
				files = append(files, entry.Name())
			}
		}
		slices.Sort(files)
		if len(files) > maxSpecFiles {
			files = files[:maxSpecFiles]
		}
		for _, name := range files {
			if !utf8.ValidString(name) {
				continue
			}
			shown := display + "/" + name
			content, err := readSpec(filepath.Join(root, directory, name))
			if err != nil {
				problems = append(problems, fmt.Sprintf("Could not read %s: %s.", shown, err))
				continue
			}
			var names []string
			var gpu bool
			if strings.HasSuffix(name, ".json") {
				names, gpu, err = parseCDIJSON(content)
			} else {
				names, gpu, err = parseCDIYAML(content)
			}
			switch {
			case err != nil:
				problems = append(problems, fmt.Sprintf("Could not parse %s: %s.", shown, err))
			case gpu:
				foundIn = append(foundIn, shown)
				for _, device := range names {
					devices[gpuDevicePrefix+device] = true
				}
			}
		}
	}
	sorted := make([]string, 0, len(devices))
	for device := range devices {
		sorted = append(sorted, device)
	}
	slices.Sort(sorted)
	gpus := 0
	for _, device := range sorted {
		name := strings.TrimPrefix(device, gpuDevicePrefix)
		if name != "" && !strings.ContainsFunc(name, func(r rune) bool { return r < '0' || r > '9' }) {
			gpus++
		}
	}
	var check string
	switch {
	case len(foundIn) > 0:
		noun, names := "devices", "names"
		if gpus == 1 {
			noun = "device"
		}
		if len(sorted) == 1 {
			names = "name"
		}
		check = fmt.Sprintf("Found %d NVIDIA GPU %s (%d CDI %s) in %s.", gpus, noun, len(sorted), names, strings.Join(foundIn, ", "))
		for _, problem := range problems {
			check += " " + problem
		}
	case len(problems) > 0:
		check = problems[0]
	default:
		check = "No CDI spec for nvidia.com/gpu in /etc/cdi or /var/run/cdi."
	}
	return gpuInventory{devices: sorted, check: check}
}

// extension is the extension of a file name like Rust's Path::extension: a
// name that starts with its only dot has none.
func extension(name string) string {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || name == ".." {
		return ""
	}
	return name[dot+1:]
}

func readSpec(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", errors.New(ioErrorKind(err))
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a file")
	}
	if info.Size() > maxSpecBytes {
		return "", errors.New("larger than 4 MiB")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New(ioErrorKind(err))
	}
	if !utf8.Valid(content) {
		return "", errors.New("invalid data")
	}
	return string(content), nil
}

// validDeviceName is a device name of the CDI specification.
func validDeviceName(name string) bool {
	if name == "" || len(name) > 128 || !isASCIIAlphanumeric(name[0]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !isASCIIAlphanumeric(c) && strings.IndexByte("_.:-", c) < 0 {
			return false
		}
	}
	return true
}

func checkedDeviceNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("the spec has no devices")
	}
	for _, name := range names {
		if !validDeviceName(name) {
			shown := []rune(name)
			if len(shown) > 64 {
				shown = shown[:64]
			}
			return nil, fmt.Errorf("the device name %s is invalid", rustDebug(string(shown)))
		}
	}
	return names, nil
}

// parseCDIJSON reads the device names of a JSON spec. gpu is false for a
// spec of another kind. Like serde, keys match exactly, a key may not repeat,
// and kind and each device name must be strings.
func parseCDIJSON(content string) (names []string, gpu bool, err error) {
	invalid := errors.New("the JSON is invalid")
	if hasLoneSurrogate(content) {
		return nil, false, invalid
	}
	decoder := json.NewDecoder(strings.NewReader(content))
	var kind *string
	var devices []string
	seenDevices := false
	err = decodeObject(decoder, func(key string) error {
		switch key {
		case "kind":
			if kind != nil {
				return invalid
			}
			var value string
			if err := decodeString(decoder, &value); err != nil {
				return err
			}
			kind = &value
		case "devices":
			if seenDevices {
				return invalid
			}
			seenDevices = true
			return decodeArray(decoder, func() error {
				var name *string
				if err := decodeObject(decoder, func(key string) error {
					if key != "name" {
						return skipValue(decoder)
					}
					if name != nil {
						return invalid
					}
					var value string
					if err := decodeString(decoder, &value); err != nil {
						return err
					}
					name = &value
					return nil
				}); err != nil {
					return err
				}
				if name == nil {
					return invalid
				}
				devices = append(devices, *name)
				return nil
			})
		default:
			return skipValue(decoder)
		}
		return nil
	})
	if err != nil || kind == nil {
		return nil, false, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false, invalid
	}
	if *kind != gpuKind {
		return nil, false, nil
	}
	names, err = checkedDeviceNames(devices)
	return names, err == nil, err
}

func decodeObject(decoder *json.Decoder, field func(key string) error) error {
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errors.New("not an object")
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if err := field(token.(string)); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func decodeArray(decoder *json.Decoder, item func() error) error {
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return errors.New("not an array")
	}
	for decoder.More() {
		if err := item(); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func decodeString(decoder *json.Decoder, value *string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	text, ok := token.(string)
	if !ok {
		return errors.New("not a string")
	}
	*value = text
	return nil
}

func skipValue(decoder *json.Decoder) error {
	var raw json.RawMessage
	return decoder.Decode(&raw)
}

// parseCDIYAML reads the device names of a YAML spec as `nvidia-ctk cdi
// generate` writes it: the top-level keys `kind:` and `devices:`, and in each
// item of devices a `name:` at the indentation of the item. gpu is false for
// a spec of another kind. Flow style, anchors, and more than one document
// are refused.
func parseCDIYAML(content string) (names []string, gpu bool, err error) {
	var kind *string
	inDevices := false
	// itemIndent is the indentation of the `-` of a device item; -1 before
	// the first item.
	itemIndent := -1
	seenContent := false
	for _, line := range rustLines(content) {
		trimmed := strings.TrimRightFunc(line, unicode.IsSpace)
		text := strings.TrimLeftFunc(trimmed, unicode.IsSpace)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if text == "---" {
			if seenContent {
				return nil, false, errors.New("the spec has more than one YAML document")
			}
			continue
		}
		seenContent = true
		if strings.Contains(line, "\t") {
			return nil, false, errors.New("the YAML has a tab")
		}
		indent := len(trimmed) - len(text)
		if indent == 0 && !strings.HasPrefix(text, "-") {
			inDevices = false
			key, value, ok := strings.Cut(text, ":")
			if !ok {
				return nil, false, errors.New("the YAML is invalid")
			}
			value = strings.TrimSpace(value)
			switch key {
			case "kind":
				if kind != nil {
					return nil, false, errors.New("the spec has two kinds")
				}
				parsed, err := yamlScalar(value)
				if err != nil {
					return nil, false, err
				}
				kind = &parsed
			case "devices":
				if value != "" {
					return nil, false, errors.New("the devices are not a block list")
				}
				if itemIndent >= 0 || len(names) > 0 {
					return nil, false, errors.New("the spec has two device lists")
				}
				inDevices = true
			}
			continue
		}
		if !inDevices {
			continue
		}
		dash, rest := false, text
		if after, ok := strings.CutPrefix(text, "-"); ok && (after == "" || strings.HasPrefix(after, " ")) {
			dash, rest = true, strings.TrimLeftFunc(after, unicode.IsSpace)
		}
		if itemIndent < 0 {
			itemIndent = indent
		}
		if !dash && itemIndent == indent && indent > 0 {
			// A key at the indentation of the `-` ends an indented list.
			return nil, false, errors.New("the YAML is invalid")
		}
		keyIndent := indent
		if dash && indent == itemIndent {
			if rest == "" {
				continue
			}
			keyIndent = itemIndent + 2
		}
		if keyIndent != itemIndent+2 {
			continue
		}
		if value, ok := strings.CutPrefix(rest, "name:"); ok {
			parsed, err := yamlScalar(strings.TrimSpace(value))
			if err != nil {
				return nil, false, err
			}
			names = append(names, parsed)
		}
	}
	switch {
	case kind == nil:
		return nil, false, errors.New("the spec has no kind")
	case *kind != gpuKind:
		return nil, false, nil
	}
	names, err = checkedDeviceNames(names)
	return names, err == nil, err
}

// yamlScalar is a plain or quoted YAML scalar without escapes.
func yamlScalar(value string) (string, error) {
	unquoted := value
	if inner, ok := strings.CutPrefix(value, `"`); ok && strings.HasSuffix(inner, `"`) {
		unquoted = strings.TrimSuffix(inner, `"`)
	} else if inner, ok := strings.CutPrefix(value, "'"); ok && strings.HasSuffix(inner, "'") {
		unquoted = strings.TrimSuffix(inner, "'")
	}
	if unquoted == "" || strings.ContainsFunc(unquoted, func(r rune) bool {
		return strings.ContainsRune("\"'\\{}[]&*!|>%@`#", r) || unicode.IsControl(r)
	}) {
		return "", errors.New("a YAML value is not supported")
	}
	return unquoted, nil
}

// deviceArgs validates cdi_devices against the current inventory below root
// and returns their --device arguments.
func deviceArgs(root string, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if len(names) > maxCDIDevices {
		return nil, errors.New("The workload has too many GPU devices.")
	}
	unique := make(map[string]bool, len(names))
	for _, name := range names {
		device, ok := strings.CutPrefix(name, gpuDevicePrefix)
		if !ok || !validDeviceName(device) {
			return nil, errors.New("A GPU device must be a CDI name of the kind nvidia.com/gpu.")
		}
		if unique[name] {
			return nil, fmt.Errorf("The GPU device %s is set twice.", name)
		}
		unique[name] = true
	}
	available := inventory(root).devices
	args := make([]string, 0, len(names)*2)
	for _, name := range names {
		if !slices.Contains(available, name) {
			return nil, fmt.Errorf("The GPU device %s is not in the CDI specs of the Node.", name)
		}
		args = append(args, "--device", name)
	}
	return args, nil
}
