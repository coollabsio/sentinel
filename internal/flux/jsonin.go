package flux

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/serdejson"
)

// Request bodies are decoded like the axum Json extractor of the Rust Flux:
// serde_json 1.0.151 with serde_path_to_error and the serde derive rules of
// the Rust structs.
//
//   - Keys match exactly. A field is required unless it is a pointer (an
//     Option) or tagged `,default`; null is only accepted for a pointer; a
//     repeated field is an error; unknown fields are ignored.
//   - The body is read in order, so the first problem in it is the error,
//     with its path and its line and column.
//   - A struct is also accepted as a JSON array of its fields in order.
//   - A struct field tagged `json:",flatten"` takes its fields from the
//     unknown keys of the same object, like `#[serde(flatten)]`. Its errors
//     have no path and the position of the end of the object.
//   - A string type with an enumVariants method is a serde enum of unit
//     variants; a type with decodeUntagged is a serde untagged enum.

const jsonRecursionLimit = 128

// jsonError is a body that the Rust Flux refuses: a syntax error (HTTP 400)
// or valid JSON of the wrong shape (HTTP 422).
type jsonError struct {
	syntax  bool
	path    string
	message string
	line    int
	column  int
	// unplaced is an error of a buffered value, which serde_json places
	// after the end of the enclosing array or object.
	unplaced bool
}

func (e *jsonError) Error() string {
	text := fmt.Sprintf("%s at line %d column %d", e.message, e.line, e.column)
	if e.path != "" {
		return e.path + ": " + text
	}
	return text
}

// jsonUnitEnum is a string type that holds one of its variants.
type jsonUnitEnum interface{ enumVariants() []string }

// jsonUntagged decodes a serde untagged enum from a JSON value that is
// already known to be valid JSON.
type jsonUntagged interface {
	decodeUntagged(raw []byte) bool
	untaggedName() string
}

var (
	unitEnumType = reflect.TypeFor[jsonUnitEnum]()
	untaggedType = reflect.TypeFor[jsonUntagged]()
)

// defaulter sets the default of a field that is not the zero value before
// the fields of a JSON object are decoded into it.
type defaulter interface{ setDefaults() }

func decodeStrict(data []byte, target any) error {
	d := &jsonDecoder{data: data, remaining: jsonRecursionLimit}
	if err := d.value(reflect.ValueOf(target).Elem(), ""); err != nil {
		return err
	}
	if d.skipWhitespace() {
		return d.peekError(true, "", "trailing characters")
	}
	return nil
}

// decodeContent decodes a value that was already read once, like serde's
// ContentDeserializer. The caller gives an error its path and position.
func decodeContent(raw []byte, value reflect.Value) error {
	d := &jsonDecoder{data: raw, remaining: math.MaxInt, buffered: true}
	return d.value(value, "")
}

type jsonDecoder struct {
	data      []byte
	index     int
	remaining int
	// buffered decodes a value that was read once, like serde's
	// ContentDeserializer.
	buffered bool
}

func (d *jsonDecoder) errorAt(index int, syntax bool, path, message string) *jsonError {
	start := bytes.LastIndexByte(d.data[:index], '\n') + 1
	return &jsonError{
		syntax:  syntax,
		path:    path,
		message: message,
		line:    1 + bytes.Count(d.data[:start], []byte{'\n'}),
		column:  index - start,
	}
}

// fail is serde_json's error at the current index.
func (d *jsonDecoder) fail(syntax bool, path, message string) *jsonError {
	return d.errorAt(d.index, syntax, path, message)
}

// peekError is serde_json's error at the byte after the current index.
func (d *jsonDecoder) peekError(syntax bool, path, message string) *jsonError {
	return d.errorAt(min(len(d.data), d.index+1), syntax, path, message)
}

// skipWhitespace reports whether a byte follows the whitespace.
func (d *jsonDecoder) skipWhitespace() bool {
	for d.index < len(d.data) {
		switch d.data[d.index] {
		case ' ', '\n', '\t', '\r':
			d.index++
		default:
			return true
		}
	}
	return false
}

func (d *jsonDecoder) peek() byte { return d.data[d.index] }

func (d *jsonDecoder) peekOrNull() byte {
	if d.index < len(d.data) {
		return d.data[d.index]
	}
	return 0
}

func (d *jsonDecoder) enter(path string) error {
	d.remaining--
	if d.remaining == 0 {
		return d.peekError(true, path, "recursion limit exceeded")
	}
	return nil
}

func (d *jsonDecoder) leave() { d.remaining++ }

// placeInObject gives an unplaced error of a member the position after the
// `}` that may follow it, as serde_json does after end_map.
func (d *jsonDecoder) placeInObject(err error) error {
	unplaced, ok := err.(*jsonError)
	if !ok || !unplaced.unplaced {
		return err
	}
	if d.skipWhitespace() && d.peek() == '}' {
		d.index++
	}
	return d.fail(false, unplaced.path, unplaced.message)
}

// placeInArray is placeInObject for an element, after end_seq.
func (d *jsonDecoder) placeInArray(err error) error {
	unplaced, ok := err.(*jsonError)
	if !ok || !unplaced.unplaced {
		return err
	}
	if d.skipWhitespace() && (d.peek() == ']' || d.peek() == ',') {
		d.index++
	}
	return d.fail(false, unplaced.path, unplaced.message)
}

func (d *jsonDecoder) value(value reflect.Value, path string) error {
	if !d.skipWhitespace() {
		return d.peekError(true, path, "EOF while parsing a value")
	}
	valueType := value.Type()
	if valueType.Kind() == reflect.Pointer {
		if d.peek() == 'n' {
			d.index++
			if err := d.ident("ull", path); err != nil {
				return err
			}
			value.SetZero()
			return nil
		}
		element := reflect.New(valueType.Elem())
		if err := d.value(element.Elem(), path); err != nil {
			return err
		}
		value.Set(element)
		return nil
	}
	if reflect.PointerTo(valueType).Implements(untaggedType) {
		start := d.index
		if err := d.content(path); err != nil {
			return err
		}
		untagged := value.Addr().Interface().(jsonUntagged)
		if !untagged.decodeUntagged(d.data[start:d.index]) {
			return &jsonError{path: path, message: "data did not match any variant of untagged enum " + untagged.untaggedName(), unplaced: true}
		}
		return nil
	}
	if valueType.Implements(unitEnumType) {
		return d.unitEnum(value, path)
	}
	switch valueType.Kind() {
	case reflect.String:
		if d.peek() != '"' {
			return d.invalidType(path, "a string")
		}
		d.index++
		text, err := d.str(path, true)
		if err != nil {
			return err
		}
		value.SetString(text)
	case reflect.Bool:
		switch d.peek() {
		case 't':
			d.index++
			if err := d.ident("rue", path); err != nil {
				return err
			}
			value.SetBool(true)
		case 'f':
			d.index++
			if err := d.ident("alse", path); err != nil {
				return err
			}
			value.SetBool(false)
		default:
			return d.invalidType(path, "a boolean")
		}
	case reflect.Uint32, reflect.Uint64, reflect.Int32, reflect.Int64, reflect.Float64:
		if c := d.peek(); c != '-' && !isDigit(c) {
			return d.invalidType(path, numberName(valueType.Kind()))
		}
		number, err := d.number(path)
		if err != nil {
			return err
		}
		return d.setNumber(value, number, path)
	case reflect.Slice:
		if d.peek() != '[' {
			return d.invalidType(path, "a sequence")
		}
		return d.slice(value, path)
	case reflect.Map:
		if d.peek() != '{' {
			return d.invalidType(path, "a map")
		}
		return d.mapValue(value, path)
	case reflect.Struct:
		fields := jsonFieldsOf(valueType)
		switch {
		case d.peek() == '{':
			return d.structObject(value, fields, path)
		case d.peek() == '[' && !fields.flatten:
			return d.structArray(value, fields, path)
		default:
			return d.invalidType(path, "struct "+rustTypeName(valueType))
		}
	default:
		panic("flux: no JSON decoding for " + valueType.String())
	}
	return nil
}

// invalidType reads the value that does not fit, like serde_json's
// peek_invalid_type.
func (d *jsonDecoder) invalidType(path, expected string) error {
	var unexpected string
	switch c := d.peek(); {
	case c == 'n':
		d.index++
		if err := d.ident("ull", path); err != nil {
			return err
		}
		unexpected = "null"
	case c == 't':
		d.index++
		if err := d.ident("rue", path); err != nil {
			return err
		}
		unexpected = "boolean `true`"
	case c == 'f':
		d.index++
		if err := d.ident("alse", path); err != nil {
			return err
		}
		unexpected = "boolean `false`"
	case c == '-' || isDigit(c):
		number, err := d.number(path)
		if err != nil {
			return err
		}
		unexpected = number.unexpected()
	case c == '"':
		d.index++
		text, err := d.str(path, true)
		if err != nil {
			return err
		}
		unexpected = "string " + rustDebugString(text)
	case c == '[':
		unexpected = "sequence"
	case c == '{':
		unexpected = "map"
	default:
		return d.peekError(true, path, "expected value")
	}
	return d.fail(false, path, "invalid type: "+unexpected+", expected "+expected)
}

func (d *jsonDecoder) ident(rest, path string) error {
	for index := range len(rest) {
		if d.index == len(d.data) {
			return d.fail(true, path, "EOF while parsing a value")
		}
		next := d.data[d.index]
		d.index++
		if next != rest[index] {
			return d.fail(true, path, "expected ident")
		}
	}
	return nil
}

// unitEnum reads a variant as a string, or as `{"variant": null}`.
func (d *jsonDecoder) unitEnum(value reflect.Value, path string) error {
	variants := value.Interface().(jsonUnitEnum).enumVariants()
	variant := func() (string, error) {
		text, err := d.str(path, true)
		if err != nil {
			return "", err
		}
		for _, candidate := range variants {
			if text == candidate {
				return text, nil
			}
		}
		return "", d.fail(false, path, fmt.Sprintf("unknown variant `%s`, expected %s", text, oneOf(variants)))
	}
	switch d.peek() {
	case '"':
		d.index++
		text, err := variant()
		if err != nil {
			return err
		}
		value.SetString(text)
		return nil
	case '{':
		if err := d.enter(path); err != nil {
			return err
		}
		d.index++
		if !d.skipWhitespace() {
			return d.peekError(true, path, "EOF while parsing an object")
		}
		switch d.peek() {
		case '"':
		case '}':
			return d.peekError(true, path, "expected value")
		default:
			return d.peekError(true, path, "key must be a string")
		}
		d.index++
		text, err := variant()
		if err != nil {
			return err
		}
		if err := d.colon(path); err != nil {
			return err
		}
		variantPath := joinPath(path, text)
		if !d.skipWhitespace() {
			return d.peekError(true, variantPath, "EOF while parsing a value")
		}
		if d.peek() != 'n' {
			return d.invalidType(variantPath, "unit")
		}
		d.index++
		if err := d.ident("ull", variantPath); err != nil {
			return err
		}
		if !d.skipWhitespace() {
			return d.fail(true, path, "EOF while parsing an object")
		}
		if d.peek() != '}' {
			return d.fail(true, path, "expected value")
		}
		d.index++
		d.leave()
		value.SetString(text)
		return nil
	default:
		return d.peekError(true, path, "expected value")
	}
}

// oneOf lists the variants like serde's unknown_variant.
func oneOf(variants []string) string {
	quoted := make([]string, len(variants))
	for index, variant := range variants {
		quoted[index] = "`" + variant + "`"
	}
	switch len(quoted) {
	case 1:
		return quoted[0]
	case 2:
		return quoted[0] + " or " + quoted[1]
	default:
		return "one of " + strings.Join(quoted, ", ")
	}
}

func (d *jsonDecoder) colon(path string) error {
	if !d.skipWhitespace() {
		return d.peekError(true, path, "EOF while parsing an object")
	}
	if d.peek() != ':' {
		return d.peekError(true, path, "expected `:`")
	}
	d.index++
	return nil
}

// nextKey reads the next key of an object; false at its `}`.
func (d *jsonDecoder) nextKey(path string, first *bool) (string, bool, error) {
	if !d.skipWhitespace() {
		return "", false, d.peekError(true, path, "EOF while parsing an object")
	}
	c := d.peek()
	if c == '}' {
		return "", false, nil
	}
	if *first {
		*first = false
	} else {
		if c != ',' {
			return "", false, d.peekError(true, path, "expected `,` or `}`")
		}
		d.index++
		if !d.skipWhitespace() {
			return "", false, d.peekError(true, path, "EOF while parsing a value")
		}
		c = d.peek()
	}
	switch c {
	case '"':
		d.index++
		key, err := d.str(path, true)
		return key, err == nil, err
	case '}':
		return "", false, d.peekError(true, path, "trailing comma")
	default:
		return "", false, d.peekError(true, path, "key must be a string")
	}
}

// nextElement reports whether an array has another element.
func (d *jsonDecoder) nextElement(path string, first *bool) (bool, error) {
	if !d.skipWhitespace() {
		return false, d.peekError(true, path, "EOF while parsing a list")
	}
	c := d.peek()
	if c == ']' {
		return false, nil
	}
	if *first {
		*first = false
		return true, nil
	}
	if c != ',' {
		return false, d.peekError(true, path, "expected `,` or `]`")
	}
	d.index++
	if !d.skipWhitespace() {
		return false, d.peekError(true, path, "EOF while parsing a value")
	}
	if d.peek() == ']' {
		return false, d.peekError(true, path, "trailing comma")
	}
	return true, nil
}

func (d *jsonDecoder) endArray(path string) error {
	if !d.skipWhitespace() {
		return d.peekError(true, path, "EOF while parsing a list")
	}
	switch d.peek() {
	case ']':
		d.index++
		return nil
	case ',':
		d.index++
		if d.skipWhitespace() && d.peek() == ']' {
			return d.peekError(true, path, "trailing comma")
		}
	}
	return d.peekError(true, path, "trailing characters")
}

func elementPath(path string, index int) string {
	return path + "[" + strconv.Itoa(index) + "]"
}

func (d *jsonDecoder) slice(value reflect.Value, path string) error {
	if err := d.enter(path); err != nil {
		return err
	}
	d.index++
	result := reflect.MakeSlice(value.Type(), 0, 0)
	first := true
	for index := 0; ; index++ {
		more, err := d.nextElement(path, &first)
		if err != nil {
			return err
		}
		if !more {
			break
		}
		element := reflect.New(value.Type().Elem()).Elem()
		if err := d.value(element, elementPath(path, index)); err != nil {
			return d.placeInArray(err)
		}
		result = reflect.Append(result, element)
	}
	if err := d.endArray(path); err != nil {
		return err
	}
	d.leave()
	value.Set(result)
	return nil
}

func (d *jsonDecoder) mapValue(value reflect.Value, path string) error {
	if err := d.enter(path); err != nil {
		return err
	}
	d.index++
	result := reflect.MakeMap(value.Type())
	first := true
	for {
		key, more, err := d.nextKey(path, &first)
		if err != nil {
			return err
		}
		if !more {
			break
		}
		if err := d.colon(path); err != nil {
			return err
		}
		element := reflect.New(value.Type().Elem()).Elem()
		if err := d.value(element, joinPath(path, key)); err != nil {
			return d.placeInObject(err)
		}
		result.SetMapIndex(reflect.ValueOf(key).Convert(value.Type().Key()), element)
	}
	d.index++
	d.leave()
	value.Set(result)
	return nil
}

// requestField is a field of a request struct.
type requestField struct {
	name  string
	index int
	// required in an object: not a pointer (an Option) and not `,default`.
	required bool
	// required in an array: not `,default`.
	positional bool
	flatten    bool
}

type jsonFields struct {
	fields  []requestField
	byName  map[string]int
	flatten bool
}

var jsonFieldCache sync.Map

func jsonFieldsOf(structType reflect.Type) *jsonFields {
	if cached, ok := jsonFieldCache.Load(structType); ok {
		return cached.(*jsonFields)
	}
	result := &jsonFields{byName: map[string]int{}}
	for index := range structType.NumField() {
		field := structType.Field(index)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if options == "flatten" {
			result.flatten = true
		} else if name == "" || name == "-" {
			continue
		}
		result.byName[name] = len(result.fields)
		result.fields = append(result.fields, requestField{
			name:       name,
			index:      index,
			required:   options != "default" && options != "flatten" && field.Type.Kind() != reflect.Pointer,
			positional: options != "default",
			flatten:    options == "flatten",
		})
	}
	jsonFieldCache.Store(structType, result)
	return result
}

// structObject reads a struct from an object in the order of its keys,
// like serde's derived visit_map.
func (d *jsonDecoder) structObject(value reflect.Value, fields *jsonFields, path string) error {
	if err := d.enter(path); err != nil {
		return err
	}
	d.index++
	if defaults, ok := value.Addr().Interface().(defaulter); ok {
		defaults.setDefaults()
	}
	seen := make([]bool, len(fields.fields))
	var collected []contentEntry
	first := true
	for {
		key, more, err := d.nextKey(path, &first)
		if err != nil {
			return err
		}
		if !more {
			break
		}
		position, known := fields.byName[key]
		if known && fields.fields[position].flatten {
			known = false
		}
		if known && seen[position] {
			return d.fail(false, path, "duplicate field `"+key+"`")
		}
		if err := d.colon(path); err != nil {
			return err
		}
		keyPath := joinPath(path, key)
		switch {
		case known:
			seen[position] = true
			if err := d.value(value.Field(fields.fields[position].index), keyPath); err != nil {
				return d.placeInObject(err)
			}
		case fields.flatten:
			d.skipWhitespace()
			start := d.index
			if err := d.content(keyPath); err != nil {
				return err
			}
			collected = append(collected, contentEntry{key: key, raw: d.data[start:d.index]})
		default:
			if err := d.ignore(keyPath); err != nil {
				return err
			}
		}
	}
	d.index++
	d.leave()
	for position, field := range fields.fields {
		if field.flatten {
			if message := decodeFlattened(collected, value.Field(field.index)); message != "" {
				return d.fail(false, "", message)
			}
			continue
		}
		if field.required && !seen[position] {
			return d.fail(false, path, "missing field `"+field.name+"`")
		}
	}
	return nil
}

// structArray reads a struct from an array of its fields, like serde's
// derived visit_seq. A missing field with a default keeps it.
func (d *jsonDecoder) structArray(value reflect.Value, fields *jsonFields, path string) error {
	if err := d.enter(path); err != nil {
		return err
	}
	d.index++
	if defaults, ok := value.Addr().Interface().(defaulter); ok {
		defaults.setDefaults()
	}
	missing := ""
	first := true
	for position, field := range fields.fields {
		more, err := d.nextElement(path, &first)
		if err != nil {
			return err
		}
		if !more {
			if field.positional {
				elements := "elements"
				if len(fields.fields) == 1 {
					elements = "element"
				}
				missing = fmt.Sprintf("invalid length %d, expected struct %s with %d %s",
					position, rustTypeName(value.Type()), len(fields.fields), elements)
				break
			}
			continue
		}
		if err := d.value(value.Field(field.index), elementPath(path, position)); err != nil {
			return d.placeInArray(err)
		}
	}
	if d.buffered && missing == "" {
		// serde's SeqDeserializer counts the elements that are left.
		extra := 0
		for {
			more, err := d.nextElement(path, &first)
			if err != nil {
				return err
			}
			if !more {
				break
			}
			if err := d.content(path); err != nil {
				return err
			}
			extra++
		}
		if extra > 0 {
			elements := "elements"
			if len(fields.fields) == 1 {
				elements = "element"
			}
			return d.fail(false, path, fmt.Sprintf("invalid length %d, expected %d %s in sequence",
				len(fields.fields)+extra, len(fields.fields), elements))
		}
	}
	endErr := d.endArray(path)
	if missing != "" {
		return d.fail(false, path, missing)
	}
	if endErr != nil {
		return endErr
	}
	d.leave()
	return nil
}

type contentEntry struct {
	key string
	raw []byte
}

// decodeFlattened decodes the unknown keys of an object into a flattened
// struct, like serde's FlatMapDeserializer. It returns the error message.
func decodeFlattened(entries []contentEntry, value reflect.Value) string {
	if defaults, ok := value.Addr().Interface().(defaulter); ok {
		defaults.setDefaults()
	}
	fields := jsonFieldsOf(value.Type())
	seen := make([]bool, len(fields.fields))
	for _, entry := range entries {
		position, known := fields.byName[entry.key]
		if !known {
			continue
		}
		if seen[position] {
			return "duplicate field `" + entry.key + "`"
		}
		seen[position] = true
		if err := decodeContent(entry.raw, value.Field(fields.fields[position].index)); err != nil {
			return err.(*jsonError).message
		}
	}
	for position, field := range fields.fields {
		if field.required && !seen[position] {
			return "missing field `" + field.name + "`"
		}
	}
	return ""
}

// content reads any value and checks it, like serde's Content buffering of
// a flattened or untagged value.
func (d *jsonDecoder) content(path string) error {
	if !d.skipWhitespace() {
		return d.peekError(true, path, "EOF while parsing a value")
	}
	switch c := d.peek(); {
	case c == 'n':
		d.index++
		return d.ident("ull", path)
	case c == 't':
		d.index++
		return d.ident("rue", path)
	case c == 'f':
		d.index++
		return d.ident("alse", path)
	case c == '-' || isDigit(c):
		_, err := d.number(path)
		return err
	case c == '"':
		d.index++
		_, err := d.str(path, true)
		return err
	case c == '[':
		if err := d.enter(path); err != nil {
			return err
		}
		d.index++
		first := true
		for index := 0; ; index++ {
			more, err := d.nextElement(path, &first)
			if err != nil {
				return err
			}
			if !more {
				break
			}
			if err := d.content(elementPath(path, index)); err != nil {
				return err
			}
		}
		if err := d.endArray(path); err != nil {
			return err
		}
		d.leave()
		return nil
	case c == '{':
		if err := d.enter(path); err != nil {
			return err
		}
		d.index++
		first := true
		for {
			key, more, err := d.nextKey(path, &first)
			if err != nil {
				return err
			}
			if !more {
				break
			}
			if err := d.colon(path); err != nil {
				return err
			}
			if err := d.content(joinPath(path, key)); err != nil {
				return err
			}
		}
		d.index++
		d.leave()
		return nil
	default:
		return d.peekError(true, path, "expected value")
	}
}

// ignore skips an unknown field, like serde_json's ignore_value: strings are
// not checked for UTF-8 or surrogates, numbers not for range, and there is
// no depth limit.
func (d *jsonDecoder) ignore(path string) error {
	var stack []byte
	for {
		if !d.skipWhitespace() {
			return d.peekError(true, path, "EOF while parsing a value")
		}
		var opened byte
		switch c := d.peek(); {
		case c == 'n':
			d.index++
			if err := d.ident("ull", path); err != nil {
				return err
			}
		case c == 't':
			d.index++
			if err := d.ident("rue", path); err != nil {
				return err
			}
		case c == 'f':
			d.index++
			if err := d.ident("alse", path); err != nil {
				return err
			}
		case c == '-':
			d.index++
			if err := d.ignoreNumber(path); err != nil {
				return err
			}
		case isDigit(c):
			if err := d.ignoreNumber(path); err != nil {
				return err
			}
		case c == '"':
			d.index++
			if _, err := d.str(path, false); err != nil {
				return err
			}
		case c == '[' || c == '{':
			d.index++
			opened = c
		default:
			return d.peekError(true, path, "expected value")
		}
		var frame byte
		acceptComma := false
		if opened != 0 {
			frame = opened
		} else {
			if len(stack) == 0 {
				return nil
			}
			frame, stack = stack[len(stack)-1], stack[:len(stack)-1]
			acceptComma = true
		}
	closing:
		for {
			if !d.skipWhitespace() {
				if !acceptComma {
					break
				}
				if frame == '[' {
					return d.peekError(true, path, "EOF while parsing a list")
				}
				return d.peekError(true, path, "EOF while parsing an object")
			}
			switch c := d.peek(); {
			case c == ',' && acceptComma:
				d.index++
				break closing
			case c == ']' && frame == '[', c == '}' && frame == '{':
			default:
				if !acceptComma {
					break closing
				}
				if frame == '[' {
					return d.peekError(true, path, "expected `,` or `]`")
				}
				return d.peekError(true, path, "expected `,` or `}`")
			}
			d.index++
			if len(stack) == 0 {
				return nil
			}
			frame, stack = stack[len(stack)-1], stack[:len(stack)-1]
			acceptComma = true
		}
		if frame == '{' {
			if !d.skipWhitespace() {
				return d.peekError(true, path, "EOF while parsing an object")
			}
			if d.peek() != '"' {
				return d.peekError(true, path, "key must be a string")
			}
			d.index++
			if _, err := d.str(path, false); err != nil {
				return err
			}
			if err := d.colon(path); err != nil {
				return err
			}
		}
		stack = append(stack, frame)
	}
}

func (d *jsonDecoder) ignoreNumber(path string) error {
	next := d.peekOrNull()
	if d.index < len(d.data) {
		d.index++
	}
	switch {
	case next == '0':
		if isDigit(d.peekOrNull()) {
			return d.peekError(true, path, "invalid number")
		}
	case next >= '1' && next <= '9':
		for isDigit(d.peekOrNull()) {
			d.index++
		}
	default:
		return d.fail(true, path, "invalid number")
	}
	if d.peekOrNull() == '.' {
		d.index++
		digits := false
		for isDigit(d.peekOrNull()) {
			d.index++
			digits = true
		}
		if !digits {
			return d.peekError(true, path, "invalid number")
		}
	}
	if c := d.peekOrNull(); c == 'e' || c == 'E' {
		d.index++
		if c := d.peekOrNull(); c == '+' || c == '-' {
			d.index++
		}
		next := d.peekOrNull()
		if d.index < len(d.data) {
			d.index++
		}
		if !isDigit(next) {
			return d.fail(true, path, "invalid number")
		}
		for isDigit(d.peekOrNull()) {
			d.index++
		}
	}
	return nil
}

// str reads a string after its opening quote, like serde_json's parse_str
// (validate) or ignore_str.
func (d *jsonDecoder) str(path string, validate bool) (string, error) {
	var scratch []byte
	start := d.index
	for {
		if d.index == len(d.data) {
			return "", d.fail(true, path, "EOF while parsing a string")
		}
		switch c := d.data[d.index]; {
		case c == '"':
			scratch = append(scratch, d.data[start:d.index]...)
			d.index++
			if validate && !utf8.Valid(scratch) {
				return "", d.fail(true, path, "invalid unicode code point")
			}
			return string(scratch), nil
		case c == '\\':
			scratch = append(scratch, d.data[start:d.index]...)
			d.index++
			var err error
			if scratch, err = d.escape(path, validate, scratch); err != nil {
				return "", err
			}
			start = d.index
		case c < 0x20:
			if validate {
				d.index++
			}
			return "", d.fail(true, path, "control character (\\u0000-\\u001F) found while parsing a string")
		default:
			d.index++
		}
	}
}

func (d *jsonDecoder) escape(path string, validate bool, scratch []byte) ([]byte, error) {
	if d.index == len(d.data) {
		return nil, d.fail(true, path, "EOF while parsing a string")
	}
	c := d.data[d.index]
	d.index++
	switch c {
	case '"', '\\', '/':
		return append(scratch, c), nil
	case 'b':
		return append(scratch, '\b'), nil
	case 'f':
		return append(scratch, '\f'), nil
	case 'n':
		return append(scratch, '\n'), nil
	case 'r':
		return append(scratch, '\r'), nil
	case 't':
		return append(scratch, '\t'), nil
	case 'u':
		return d.unicodeEscape(path, validate, scratch)
	default:
		return nil, d.fail(true, path, "invalid escape")
	}
}

func (d *jsonDecoder) hexEscape(path string) (rune, error) {
	if len(d.data)-d.index < 4 {
		d.index = len(d.data)
		return 0, d.fail(true, path, "EOF while parsing a string")
	}
	digits := d.data[d.index : d.index+4]
	d.index += 4
	value, err := strconv.ParseUint(string(digits), 16, 16)
	if err != nil {
		return 0, d.fail(true, path, "invalid escape")
	}
	return rune(value), nil
}

// unicodeEscape decodes \uXXXX and a surrogate pair. Without validation a
// lone surrogate is kept as WTF-8, as serde_json's ignore does.
func (d *jsonDecoder) unicodeEscape(path string, validate bool, scratch []byte) ([]byte, error) {
	n, err := d.hexEscape(path)
	if err != nil {
		return nil, err
	}
	if validate && n >= 0xDC00 && n <= 0xDFFF {
		return nil, d.fail(true, path, "lone leading surrogate in hex escape")
	}
	for {
		if n < 0xD800 || n > 0xDBFF {
			return utf8.AppendRune(scratch, n), nil
		}
		if d.index == len(d.data) {
			return nil, d.fail(true, path, "EOF while parsing a string")
		}
		if d.data[d.index] != '\\' {
			if validate {
				d.index++
				return nil, d.fail(true, path, "unexpected end of hex escape")
			}
			return scratch, nil
		}
		d.index++
		if d.index == len(d.data) {
			return nil, d.fail(true, path, "EOF while parsing a string")
		}
		if d.data[d.index] != 'u' {
			if validate {
				d.index++
				return nil, d.fail(true, path, "unexpected end of hex escape")
			}
			return d.escape(path, validate, scratch)
		}
		d.index++
		n2, err := d.hexEscape(path)
		if err != nil {
			return nil, err
		}
		if n2 < 0xDC00 || n2 > 0xDFFF {
			if validate {
				return nil, d.fail(true, path, "lone leading surrogate in hex escape")
			}
			n = n2
			continue
		}
		return utf8.AppendRune(scratch, ((n-0xD800)<<10|(n2-0xDC00))+0x10000), nil
	}
}

// jsonNumber is a parsed number: serde_json's u64, i64 or f64.
type jsonNumber struct {
	kind     byte // 'u', 'i' or 'f'
	unsigned uint64
	signed   int64
	float    float64
}

func (n jsonNumber) unexpected() string {
	switch n.kind {
	case 'u':
		return "integer `" + strconv.FormatUint(n.unsigned, 10) + "`"
	case 'i':
		return "integer `" + strconv.FormatInt(n.signed, 10) + "`"
	default:
		return "floating point `" + serdejson.FormatFloat(n.float) + "`"
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func numberName(kind reflect.Kind) string {
	switch kind {
	case reflect.Uint32:
		return "u32"
	case reflect.Uint64:
		return "u64"
	case reflect.Int32:
		return "i32"
	case reflect.Int64:
		return "i64"
	default:
		return "f64"
	}
}

func (d *jsonDecoder) setNumber(value reflect.Value, number jsonNumber, path string) error {
	kind := value.Kind()
	invalidValue := func() error {
		return d.fail(false, path, "invalid value: "+number.unexpected()+", expected "+numberName(kind))
	}
	if kind == reflect.Float64 {
		switch number.kind {
		case 'u':
			value.SetFloat(float64(number.unsigned))
		case 'i':
			value.SetFloat(float64(number.signed))
		default:
			value.SetFloat(number.float)
		}
		return nil
	}
	if number.kind == 'f' {
		return d.fail(false, path, "invalid type: "+number.unexpected()+", expected "+numberName(kind))
	}
	switch kind {
	case reflect.Uint32, reflect.Uint64:
		limit := uint64(math.MaxUint32)
		if kind == reflect.Uint64 {
			limit = math.MaxUint64
		}
		if number.kind == 'i' || number.unsigned > limit {
			return invalidValue()
		}
		value.SetUint(number.unsigned)
	default:
		low, high := int64(math.MinInt32), int64(math.MaxInt32)
		if kind == reflect.Int64 {
			low, high = math.MinInt64, math.MaxInt64
		}
		if number.kind == 'u' {
			if number.unsigned > uint64(high) {
				return invalidValue()
			}
			value.SetInt(int64(number.unsigned))
		} else {
			if number.signed < low || number.signed > high {
				return invalidValue()
			}
			value.SetInt(number.signed)
		}
	}
	return nil
}

// number parses a number like serde_json without float_roundtrip.
func (d *jsonDecoder) number(path string) (jsonNumber, error) {
	positive := true
	if d.peek() == '-' {
		d.index++
		positive = false
	}
	if d.index == len(d.data) {
		return jsonNumber{}, d.fail(true, path, "EOF while parsing a value")
	}
	first := d.data[d.index]
	d.index++
	var significand uint64
	switch {
	case first == '0':
		if isDigit(d.peekOrNull()) {
			return jsonNumber{}, d.peekError(true, path, "invalid number")
		}
	case first >= '1' && first <= '9':
		significand = uint64(first - '0')
		for isDigit(d.peekOrNull()) {
			digit := uint64(d.peekOrNull() - '0')
			if significand >= math.MaxUint64/10 && (significand > math.MaxUint64/10 || digit > math.MaxUint64%10) {
				value, err := d.longInteger(positive, significand, path)
				return jsonNumber{kind: 'f', float: value}, err
			}
			d.index++
			significand = significand*10 + digit
		}
	default:
		return jsonNumber{}, d.fail(true, path, "invalid number")
	}
	switch d.peekOrNull() {
	case '.':
		value, err := d.decimal(positive, significand, 0, path)
		return jsonNumber{kind: 'f', float: value}, err
	case 'e', 'E':
		value, err := d.exponent(positive, significand, 0, path)
		return jsonNumber{kind: 'f', float: value}, err
	}
	if positive {
		return jsonNumber{kind: 'u', unsigned: significand}, nil
	}
	negative := -int64(significand)
	if negative >= 0 {
		return jsonNumber{kind: 'f', float: -float64(significand)}, nil
	}
	return jsonNumber{kind: 'i', signed: negative}, nil
}

func (d *jsonDecoder) longInteger(positive bool, significand uint64, path string) (float64, error) {
	exponent := 0
	for {
		switch c := d.peekOrNull(); {
		case isDigit(c):
			d.index++
			exponent++
		case c == '.':
			return d.decimal(positive, significand, exponent, path)
		case c == 'e' || c == 'E':
			return d.exponent(positive, significand, exponent, path)
		default:
			return d.fromParts(positive, significand, exponent, path)
		}
	}
}

func (d *jsonDecoder) decimal(positive bool, significand uint64, exponentBefore int, path string) (float64, error) {
	d.index++
	exponentAfter := 0
	for isDigit(d.peekOrNull()) {
		digit := uint64(d.peekOrNull() - '0')
		if significand >= math.MaxUint64/10 && (significand > math.MaxUint64/10 || digit > math.MaxUint64%10) {
			for isDigit(d.peekOrNull()) {
				d.index++
			}
			if c := d.peekOrNull(); c == 'e' || c == 'E' {
				return d.exponent(positive, significand, exponentBefore+exponentAfter, path)
			}
			return d.fromParts(positive, significand, exponentBefore+exponentAfter, path)
		}
		d.index++
		significand = significand*10 + digit
		exponentAfter--
	}
	if exponentAfter == 0 {
		if d.index == len(d.data) {
			return 0, d.peekError(true, path, "EOF while parsing a value")
		}
		return 0, d.peekError(true, path, "invalid number")
	}
	if c := d.peekOrNull(); c == 'e' || c == 'E' {
		return d.exponent(positive, significand, exponentBefore+exponentAfter, path)
	}
	return d.fromParts(positive, significand, exponentBefore+exponentAfter, path)
}

func (d *jsonDecoder) exponent(positive bool, significand uint64, startingExponent int, path string) (float64, error) {
	d.index++
	positiveExponent := true
	switch d.peekOrNull() {
	case '+':
		d.index++
	case '-':
		d.index++
		positiveExponent = false
	}
	if d.index == len(d.data) {
		return 0, d.fail(true, path, "EOF while parsing a value")
	}
	next := d.data[d.index]
	d.index++
	if !isDigit(next) {
		return 0, d.fail(true, path, "invalid number")
	}
	exponent := int32(next - '0')
	for isDigit(d.peekOrNull()) {
		digit := int32(d.peekOrNull() - '0')
		d.index++
		if exponent >= math.MaxInt32/10 && (exponent > math.MaxInt32/10 || digit > math.MaxInt32%10) {
			if significand != 0 && positiveExponent {
				return 0, d.fail(true, path, "number out of range")
			}
			for isDigit(d.peekOrNull()) {
				d.index++
			}
			if positive {
				return 0, nil
			}
			return math.Copysign(0, -1), nil
		}
		exponent = exponent*10 + digit
	}
	final := int64(startingExponent)
	if positiveExponent {
		final += int64(exponent)
	} else {
		final -= int64(exponent)
	}
	return d.fromParts(positive, significand, int(max(min(final, math.MaxInt32), math.MinInt32)), path)
}

// fromParts is serde_json's f64_from_parts: one multiplication or
// division by a power of ten.
func (d *jsonDecoder) fromParts(positive bool, significand uint64, exponent int, path string) (float64, error) {
	value := float64(significand)
	for {
		magnitude := exponent
		if magnitude < 0 {
			magnitude = -magnitude
		}
		if magnitude <= 308 {
			power := powersOfTen[magnitude]
			if exponent >= 0 {
				value *= power
				if math.IsInf(value, 0) {
					return 0, d.fail(true, path, "number out of range")
				}
			} else {
				value /= power
			}
			break
		}
		if value == 0 {
			break
		}
		if exponent >= 0 {
			return 0, d.fail(true, path, "number out of range")
		}
		value /= 1e308
		exponent += 308
	}
	if !positive {
		value = -value
	}
	return value, nil
}

var powersOfTen = func() [309]float64 {
	var powers [309]float64
	for exponent := range powers {
		powers[exponent], _ = strconv.ParseFloat("1e"+strconv.Itoa(exponent), 64)
	}
	return powers
}()

// rustDebugString is the Debug form of a Rust str, as serde prints an
// unexpected string.
func rustDebugString(text string) string {
	var builder strings.Builder
	builder.WriteByte('"')
	for _, r := range text {
		switch r {
		case '\t':
			builder.WriteString(`\t`)
		case '\r':
			builder.WriteString(`\r`)
		case '\n':
			builder.WriteString(`\n`)
		case '\\':
			builder.WriteString(`\\`)
		case '"':
			builder.WriteString(`\"`)
		case 0:
			builder.WriteString(`\0`)
		default:
			if unicode.In(r, unicode.Mn, unicode.Me) || r == '‌' || !unicode.IsPrint(r) && r != ' ' {
				fmt.Fprintf(&builder, `\u{%x}`, r)
			} else {
				builder.WriteRune(r)
			}
		}
	}
	builder.WriteByte('"')
	return builder.String()
}

// rustTypeName is the name of the Rust struct that a request type ports.
func rustTypeName(structType reflect.Type) string {
	name := structType.Name()
	switch name {
	case "partURL":
		return "PartUrl"
	case "pingRequest", "serverRevokeRequest":
	default:
		if base, ok := strings.CutSuffix(name, "Request"); ok {
			name = base + "ApiRequest"
		}
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// readBody reads at most limit bytes, like the axum body limit.
func readBody(body io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, nil
	}
	return data, true, nil
}
