package flux

import (
	"net/http"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestImagePruneRouteSendsTheKeepListAndReturnsTheResult(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityImagePrune)
	api.connect("server-old", "connection-2", protocol.CapabilitySystemPing)
	api.assertStatuses("/v1/commands/image.prune", []statusCase{
		{internalSecret, object{"server_id": "server-old", "command_id": "prune-1", "keep": []string{"nginx:alpine"}}, http.StatusConflict},
	})
	responses := api.postAsync("/v1/commands/image.prune", object{
		"server_id": "server-1", "command_id": "prune-2",
		"keep": []string{"nginx:alpine", "sha256:abc"}, "running_build_containers": []string{"coolify-build-b1"},
	})

	command := receiveCommand(t, outbound, responses)
	if command.CommandType != protocol.CapabilityImagePrune {
		t.Fatalf("unexpected command %v", command)
	}
	assertStrings(t, command.GetImagePrune().GetKeep(), "nginx:alpine", "sha256:abc")
	assertStrings(t, command.GetImagePrune().GetRunningBuildContainers(), "coolify-build-b1")
	available := uint64(4096)
	result := succeeded(command, 1_700_000_000_500)
	result.Payload = &v1.CommandResult_ImagePrune{ImagePrune: &v1.ImagePruneResult{
		FreedBytes: 1024, RemovedImages: []string{"docker.io/library/nginx:1"},
		RemovedContainers: []string{"coolify-build-a1"}, KeptImages: 3, DiskAvailableBytes: &available,
	}}
	api.registry.Complete("server-1", result)

	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{
		"command_id": "prune-2", "observed_at_unix_ms": 1700000000500, "freed_bytes": 1024,
		"removed_images": ["docker.io/library/nginx:1"], "removed_containers": ["coolify-build-a1"],
		"kept_images": 3, "skipped": [], "disk_available_bytes": 4096
	}`)
}

func imageBuildBody(serverID string, extra object) object {
	body := object{
		"server_id": serverID, "command_id": "build-1", "build_id": "b1",
		"builder_image": "ghcr.io/coollabsio/coolify-builder:1.0.0", "repository_url": "https://github.com/acme/api.git",
		"commit_sha": strings.Repeat("a", 40), "source_type": "dockerfile", "image": "localhost/api:1",
		"git_https_token": "token",
	}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

func TestImageBuildRouteRefusesAnUntrustedSourceWithoutTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-old", "connection-1", protocol.CapabilityImageBuild)
	outbound := api.connect("server-1", "connection-2", protocol.CapabilityImageBuild, protocol.CapabilityImageBuildUntrustedSource)
	// An older Sentinel would give the token to every repository of the host.
	api.assertStatuses("/v1/commands/image.build", []statusCase{
		{internalSecret, imageBuildBody("server-old", object{"untrusted_source": true}), http.StatusConflict},
	})
	responses := api.postAsync("/v1/commands/image.build", imageBuildBody("server-1", object{"untrusted_source": true}))
	if !receiveCommand(t, outbound, responses).GetImageBuild().GetUntrustedSource() {
		t.Fatal("the build is not marked untrusted")
	}
}

func TestImageBuildRoutePassesTheGitHttpsUsernameOnlyToASentinelWithTheCapability(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-old", "connection-1", protocol.CapabilityImageBuild)
	outbound := api.connect("server-1", "connection-2", protocol.CapabilityImageBuild, protocol.CapabilityImageBuildGitHTTPSUsername)
	body := func(serverID string) object {
		return imageBuildBody(serverID, object{"repository_url": "https://gitlab.com/acme/api.git", "git_https_username": "oauth2"})
	}
	// An older Sentinel would send the token as `x-access-token`.
	api.assertStatuses("/v1/commands/image.build", []statusCase{{internalSecret, body("server-old"), http.StatusConflict}})
	build := receiveCommand(t, outbound, api.postAsync("/v1/commands/image.build", body("server-1"))).GetImageBuild()
	if build.GetGitHttpsUsername() != "oauth2" || build.GetGitHttpsToken() != "token" {
		t.Fatalf("unexpected build %v", protocol.Redact(build))
	}
}
