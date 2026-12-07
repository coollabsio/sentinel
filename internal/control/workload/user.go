package workload

import (
	"errors"
	"strings"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const maxUserPart = 32

// userArgs validates the user of the request (`workload.user.v1`, the
// Compose `user:`) and returns its `--user` arguments. An empty value runs
// the user of the image.
func userArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	user := request.GetUser()
	if user == "" {
		return nil, nil
	}
	name, group, hasGroup := strings.Cut(user, ":")
	if !validUserPart(name) || hasGroup && !validUserPart(group) {
		return nil, errors.New("The workload user is invalid.")
	}
	return []string{"--user", user}, nil
}

// validUserPart is `[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}`.
func validUserPart(part string) bool {
	if part == "" || len(part) > maxUserPart || !isASCIIAlphanumeric(part[0]) && part[0] != '_' {
		return false
	}
	for i := 1; i < len(part); i++ {
		if c := part[i]; !isASCIIAlphanumeric(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
