package logarchive

import (
	"path/filepath"
	"strings"
)

// ownerLabels in precedence order: the first one present names the owner.
var ownerLabels = [...]string{
	"coolify.applicationUuid",
	"coolify.serviceUuid",
	"coolify.databaseUuid",
}

// Target is a Coolify-managed container whose logs are archived. Built only
// through targetFromContainer, so every field is a safe path segment.
type Target struct {
	ID    string
	Owner string
	Name  string
}

// targetFromContainer returns false for containers that are not managed by
// Coolify, have no owner label, or whose owner, name, or id is not a safe path
// segment.
func targetFromContainer(id, name string, labels map[string]string) (Target, bool) {
	if labels["coolify.managed"] != "true" {
		return Target{}, false
	}
	var owner string
	found := false
	for _, key := range ownerLabels {
		if v, ok := labels[key]; ok {
			owner, found = v, true
			break
		}
	}
	if !found {
		return Target{}, false
	}
	name = strings.TrimPrefix(name, "/")
	if !isSafeSegment(owner) || !isSafeSegment(name) || !isSafeSegment(id) {
		return Target{}, false
	}
	return Target{ID: id, Owner: owner, Name: name}, true
}

// Path is `<root>/<owner>/<name>.<first 12 chars of id>.log`.
func (t Target) Path(root string) string {
	shortID := t.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	return filepath.Join(root, t.Owner, t.Name+"."+shortID+".log")
}

// isSafeSegment matches `[A-Za-z0-9][A-Za-z0-9_.-]*` without `..`.
func isSafeSegment(segment string) bool {
	if segment == "" || !isASCIIAlnum(segment[0]) || strings.Contains(segment, "..") {
		return false
	}
	for i := 1; i < len(segment); i++ {
		c := segment[i]
		if !isASCIIAlnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
