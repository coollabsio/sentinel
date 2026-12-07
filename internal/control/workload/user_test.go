package workload

import (
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func userRequest(user string) *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: "coolify-p1test-main", User: user}
}

func TestRunsTheImageUserWithoutAValue(t *testing.T) {
	args, err := userArgs(userRequest(""))
	if err != nil || len(args) != 0 {
		t.Fatalf("%v %v", args, err)
	}
}

func TestPassesAValidUserToPodman(t *testing.T) {
	for _, user := range []string{"root", "0", "1000:1000", "www-data", "_apt", "node:node", "user.name:group-1", strings.Repeat("a", 32)} {
		args, err := userArgs(userRequest(user))
		if err != nil {
			t.Fatal(user, err)
		}
		assertEqual(t, args, []string{"--user", user})
	}
}

func TestRejectsAnInvalidUser(t *testing.T) {
	for _, user := range []string{":", ":1000", "1000:", "-1", ".hidden", "1000:1000:1000", "user name", "user;id", "$(id)", "user\n", "ro\x00ot", "über", strings.Repeat("a", 33)} {
		_, err := userArgs(userRequest(user))
		assertError(t, err, "The workload user is invalid.", user)
	}
}
