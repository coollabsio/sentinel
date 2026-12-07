package flux

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func TestValidatesAndCanonicalizesWorkloadPullPolicy(t *testing.T) {
	for value, want := range map[string]string{"": "", "missing": "", "newer": "newer", "always": "always"} {
		if got, err := workloadPullPolicy(value); got != want || err != nil {
			t.Fatalf("%q: got %q, %v", value, got, err)
		}
	}
	for _, invalid := range []string{"never", "Newer", "newer --privileged", " always"} {
		_, err := workloadPullPolicy(invalid)
		if apiErr, ok := err.(*apiError); !ok || apiErr.status != http.StatusUnprocessableEntity {
			t.Fatalf("%q: got %v", invalid, err)
		}
	}
}

func TestWorkloadDeployRouteRejectsAnInvalidPullPolicy(t *testing.T) {
	api := newTestAPI(t)
	deploy := func(pullPolicy *string) testResponse {
		body := object{
			"server_id": "server-1", "command_id": "deploy-1", "name": "coolify-test-web",
			"image": "docker.io/library/nginx:latest", "restart_policy": "unless-stopped",
		}
		if pullPolicy != nil {
			body["pull_policy"] = *pullPolicy
		}
		return api.post("/v1/commands/workload.deploy", internalSecret, body)
	}
	never := "never"
	assertStatus(t, deploy(&never), http.StatusUnprocessableEntity)
	assertStatus(t, deploy(nil), http.StatusNotFound, "no pull policy")
	for _, accepted := range []string{"", "missing", "newer", "always"} {
		assertStatus(t, deploy(&accepted), http.StatusNotFound, accepted)
	}
}

const deployPath = "/v1/commands/workload.deploy"

// deployBody is a minimal deploy with the extra fields set.
func deployBody(serverID string, extra object) object {
	body := object{
		"server_id": serverID, "command_id": "deploy-1", "name": "coolify-p1test-main",
		"image": "docker.io/library/nginx:latest", "restart_policy": "no",
	}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

func receiveDeploy(t *testing.T, outbound *Outbound, responses <-chan testResponse) *v1.WorkloadDeployRequest {
	t.Helper()
	deploy := receiveCommand(t, outbound, responses).GetWorkloadDeploy()
	if deploy == nil {
		t.Fatal("expected a deploy")
	}
	return deploy
}

func assertProtoSlice[M proto.Message](t *testing.T, got, want []M) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for index := range got {
		if !proto.Equal(got[index], want[index]) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func assertStrings(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWorkloadDeployRouteSendsFilesAndDnsSearchToASentinelThatSupportsThem(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1",
		protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadDNSSearch, protocol.CapabilityWorkloadFiles,
		protocol.CapabilityWorkloadContainerSocket, protocol.CapabilityWorkloadUser, protocol.CapabilityWorkloadRuntimeOptions)
	api.connect("server-old", "connection-2", protocol.CapabilityWorkloadDeploy)
	encoded := base64.StdEncoding.EncodeToString([]byte("listen 80;"))
	body := func(serverID string, files any) object {
		return deployBody(serverID, object{
			"dns_search":             []string{"shop.coolify.internal"},
			"files":                  files,
			"container_socket_paths": []string{"/var/run/docker.sock"},
			"user":                   "0:0",
			"shm_size_bytes":         268435456,
			"ulimits":                []object{{"name": "nofile", "soft": 1024, "hard": 65535}},
			"tmpfs":                  []object{{"path": "/tmp"}, {"path": "/cache", "size_bytes": 1048576}},
			"stop_timeout_seconds":   90,
			"tty":                    true,
			"stdin_open":             true,
		})
	}

	// A Sentinel without the capabilities would drop the fields.
	conflicts := []statusCase{
		{internalSecret, body("server-old", []object{{"path": "/etc/nginx.conf", "content_base64": encoded}}), http.StatusConflict},
		{internalSecret, deployBody("server-old", object{"container_socket_paths": []string{"/var/run/docker.sock"}}), http.StatusConflict},
		{internalSecret, deployBody("server-old", object{"user": "1000:1000"}), http.StatusConflict},
	}
	for key, value := range map[string]any{
		"shm_size_bytes":       1024,
		"ulimits":              []object{{"name": "nofile", "soft": 1, "hard": 1}},
		"tmpfs":                []object{{"path": "/tmp"}},
		"stop_timeout_seconds": 30,
		"tty":                  true,
		"stdin_open":           true,
	} {
		conflicts = append(conflicts, statusCase{internalSecret, deployBody("server-old", object{key: value}), http.StatusConflict})
	}
	api.assertStatuses(deployPath, conflicts)
	api.assertStatuses(deployPath, []statusCase{
		{internalSecret, body("server-1", []object{{"path": "/etc/nginx.conf", "content_base64": "not base64!"}}), http.StatusUnprocessableEntity},
		{internalSecret, body("server-1", []object{{"path": "/big", "content_base64": strings.Repeat("A", 1_398_108)}}), http.StatusUnprocessableEntity},
	})

	// Four files of 1 MiB fit in the body limit.
	mib := base64.StdEncoding.EncodeToString(make([]byte, 1024*1024))
	var files []object
	for index := range 4 {
		files = append(files, object{"path": fmt.Sprintf("/f%d", index), "content_base64": mib})
	}
	files = append(files,
		object{"path": "/etc/nginx.conf", "content_base64": encoded, "mode": "0600"},
		object{"path": "/data", "directory": true})
	responses := api.postAsync(deployPath, body("server-1", files))

	deploy := receiveDeploy(t, outbound, responses)
	assertStrings(t, deploy.DnsSearch, "shop.coolify.internal")
	assertStrings(t, deploy.ContainerSocketPaths, "/var/run/docker.sock")
	if deploy.User != "0:0" || deploy.GetShmSizeBytes() != 268_435_456 || deploy.GetStopTimeoutSeconds() != 90 || !deploy.Tty || !deploy.StdinOpen {
		t.Fatalf("unexpected deploy %v", protocol.Redact(deploy))
	}
	assertProtoSlice(t, deploy.Ulimits, []*v1.WorkloadUlimit{{Name: "nofile", Soft: 1024, Hard: 65_535}})
	assertProtoSlice(t, deploy.Tmpfs, []*v1.WorkloadTmpfs{{Path: "/tmp"}, {Path: "/cache", SizeBytes: 1_048_576}})
	if len(deploy.Files) != 6 || len(deploy.Files[0].Content) != 1024*1024 {
		t.Fatalf("got %d files", len(deploy.Files))
	}
	assertProtoSlice(t, deploy.Files[4:], []*v1.WorkloadFile{
		{Path: "/etc/nginx.conf", Content: []byte("listen 80;"), Mode: "0600"},
		{Path: "/data", Directory: true},
	})
	// The logged form never holds file contents.
	if strings.Contains(fmt.Sprint(protocol.Redact(deploy)), "listen") {
		t.Fatal("the redacted deploy holds the file content")
	}

	result := succeeded(&v1.Command{CommandId: "deploy-1"}, NowMillis())
	result.Payload = &v1.CommandResult_WorkloadDeploy{WorkloadDeploy: &v1.WorkloadDeployResult{
		RuntimeId: "0123abcd", Name: "coolify-p1test-main", Image: "docker.io/library/nginx:latest",
	}}
	api.registry.Complete("server-1", result)
	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusOK)
	assertJSON(t, response.body, `{"command_id":"deploy-1","observed_at_unix_ms":`+fmt.Sprint(result.ObservedAtUnixMs)+
		`,"runtime_id":"0123abcd","name":"coolify-p1test-main","image":"docker.io/library/nginx:latest"}`)
}

func TestWorkloadDeployRouteSendsSecretOwnersOnlyToASentinelThatSupportsThem(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1",
		protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadSecrets, protocol.CapabilityWorkloadSecretsOwner)
	api.connect("server-old", "connection-2", protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadSecrets)
	owned := object{
		"db_password": object{"value": "hunter2", "uid": 1000, "gid": 1001, "mode": 256},
		"api_key":     "plain",
		"token":       object{"value": "t", "uid": nil},
	}
	api.assertStatuses(deployPath, []statusCase{
		{internalSecret, deployBody("server-old", object{"secrets": owned}), http.StatusConflict},
		{internalSecret, deployBody("server-1", object{"secrets": object{"db_password": object{"value": "x", "mode": -1}}}), http.StatusUnprocessableEntity},
	})

	deploy := receiveDeploy(t, outbound, api.postAsync(deployPath, deployBody("server-1", object{"secrets": owned})))
	id := func(value uint32) *uint32 { return &value }
	assertProtoSlice(t, deploy.Secrets, []*v1.WorkloadSecret{
		{Key: "api_key", Value: "plain"},
		{Key: "db_password", Value: "hunter2", Uid: id(1000), Gid: id(1001), Mode: id(0o400)},
		{Key: "token", Value: "t"},
	})
}

func TestWorkloadDeployRouteReturnsTheSentinelFailureMessage(t *testing.T) {
	api := newTestAPI(t)
	outbound := api.connect("server-1", "connection-1", protocol.CapabilityWorkloadDeploy)
	responses := api.postAsync(deployPath, object{
		"server_id": "server-1", "command_id": "deploy-1", "name": "coolify-test-web",
		"image": "docker.io/library/nginx:latest", "restart_policy": "unless-stopped",
	})
	receiveCommand(t, outbound, responses)
	api.registry.Complete("server-1", &v1.CommandResult{
		EventId: "deploy-1:result", CommandId: "deploy-1", Status: v1.CommandStatus_COMMAND_STATUS_FAILED,
		ObservedAtUnixMs: NowMillis(),
		Payload: &v1.CommandResult_Error{Error: &v1.CommandError{
			Code: "workload_deploy_failed", Message: "listen tcp4 10.240.0.2:8080: bind: address already in use",
		}},
	})
	response := waitResponse(t, responses)
	assertStatus(t, response, http.StatusBadGateway)
	if string(response.body) != "listen tcp4 10.240.0.2:8080: bind: address already in use" ||
		response.header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected response %s %v", response, response.header)
	}
}

func TestWorkloadDeployRouteNeedsRuntimeOptionsV2AndGpuForTheNewFields(t *testing.T) {
	api := newTestAPI(t)
	api.connect("server-v1", "connection-server-v1", protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadRuntimeOptions)
	api.connect("server-v2", "connection-server-v2", protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadRuntimeOptionsV2)
	gpu := api.connect("server-gpu", "connection-server-gpu",
		protocol.CapabilityWorkloadDeploy, protocol.CapabilityWorkloadRuntimeOptionsV2, protocol.CapabilityWorkloadGPU)
	fields := object{
		"user_labels":       []object{{"key": "com.example/app", "value": "web"}},
		"init":              true,
		"read_only":         true,
		"pids_limit":        -1,
		"hostname":          "web",
		"entrypoint":        []string{"tini", "--"},
		"extra_hosts":       []object{{"name": "db", "ip": "2001:db8::1"}},
		"cap_add":           []string{"NET_ADMIN"},
		"cap_drop":          []string{"ALL"},
		"no_new_privileges": true,
		"sysctls":           []object{{"name": "net.core.somaxconn", "value": "1024"}},
	}
	var cases []statusCase
	for key, value := range fields {
		cases = append(cases, statusCase{internalSecret, deployBody("server-v1", object{key: value}), http.StatusConflict})
	}
	cases = append(cases, statusCase{internalSecret, deployBody("server-v2", object{"cdi_devices": []string{"nvidia.com/gpu=0"}}), http.StatusConflict})
	api.assertStatuses(deployPath, cases)

	fields["cdi_devices"] = []string{"nvidia.com/gpu=0"}
	deploy := receiveDeploy(t, gpu, api.postAsync(deployPath, deployBody("server-gpu", fields)))
	assertStrings(t, deploy.CdiDevices, "nvidia.com/gpu=0")
	assertProtoSlice(t, deploy.UserLabels, []*v1.WorkloadLabel{{Key: "com.example/app", Value: "web"}})
	if !deploy.Init || !deploy.ReadOnly || !deploy.NoNewPrivileges || deploy.GetPidsLimit() != -1 || deploy.PidsLimit == nil || deploy.Hostname != "web" {
		t.Fatalf("unexpected deploy %v", deploy)
	}
	assertStrings(t, deploy.Entrypoint, "tini", "--")
	assertProtoSlice(t, deploy.ExtraHosts, []*v1.WorkloadHost{{Name: "db", Ip: "2001:db8::1"}})
	assertStrings(t, deploy.CapAdd, "NET_ADMIN")
	assertStrings(t, deploy.CapDrop, "ALL")
	assertProtoSlice(t, deploy.Sysctls, []*v1.WorkloadSysctl{{Name: "net.core.somaxconn", Value: "1024"}})
}
