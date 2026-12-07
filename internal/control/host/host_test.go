package host

import (
	"errors"
	"os/exec"
	"testing"
	"time"
)

func TestParsesPodmanContainerInventory(t *testing.T) {
	containers, err := ParsePodmanContainers([]byte(`[{"Id":"container-1","Image":"docker.io/library/nginx:latest","Names":["web"],"State":"running","Health":"healthy","Restarts":2,"Created":1789237060,"StartedAt":1789237061,"Labels":{"coolify.managed":"true"},"Ports":[{"host_ip":"0.0.0.0","host_port":8080,"container_port":80,"protocol":"tcp"}]}]`))
	if err != nil || len(containers) != 1 {
		t.Fatalf("containers = %v, err = %v", containers, err)
	}
	c := containers[0]
	if c.GetRuntimeId() != "container-1" || c.GetName() != "web" || c.GetHealthStatus() != "healthy" ||
		c.GetRestartCount() != 2 || c.GetCreatedAtUnixMs() != 1_789_237_060_000 ||
		c.GetPorts()[0].GetHostPort() != 8080 || c.GetLabels()["coolify.managed"] != "true" || c.ExitCode != nil {
		t.Fatalf("container = %v", c)
	}
}

func TestReportsTheExitCodeOnlyForContainersThatEnded(t *testing.T) {
	containers, err := ParsePodmanContainers([]byte(`[
		{"Id":"a","Image":"alpine","Names":["once-ok"],"State":"exited","Exited":true,"ExitCode":0},
		{"Id":"b","Image":"alpine","Names":["once-failed"],"State":"exited","Exited":true,"ExitCode":3},
		{"Id":"c","Image":"alpine","Names":["running"],"State":"running","Exited":false,"ExitCode":0},
		{"Id":"d","Image":"alpine","Names":["created"],"State":"created","Exited":false,"ExitCode":0}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]*int32{"once-ok": ptr(int32(0)), "once-failed": ptr(int32(3)), "running": nil, "created": nil}
	for _, c := range containers {
		got, expected := c.ExitCode, want[c.GetName()]
		if (got == nil) != (expected == nil) || got != nil && *got != *expected {
			t.Errorf("%s: exit code %v, want %v", c.GetName(), got, expected)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestRejectsInvalidPodmanContainerInventory(t *testing.T) {
	for _, input := range []string{"not-json", `[{"Image":"alpine"}]`, `null`, `[] []`, "[{\"Id\":\"\xff\"}]"} {
		if _, err := ParsePodmanContainers([]byte(input)); err == nil {
			t.Errorf("%q was accepted", input)
		}
	}
}

func TestReadsHealthFromThePodman6StatusSuffix(t *testing.T) {
	containers, err := ParsePodmanContainers([]byte(`[
		{"Id":"a","Image":"i","Names":["a"],"State":"running","Status":"Up 3 minutes (healthy)"},
		{"Id":"b","Image":"i","Names":["b"],"State":"running","Status":"Up 3 minutes (health: starting)"},
		{"Id":"c","Image":"i","Names":["c"],"State":"running","Status":"Up 3 minutes"},
		{"Id":"d","Image":"i","Names":[""],"Name":"d","State":"running"}
	]`))
	if err == nil {
		t.Fatalf("an empty first name was accepted: %v", containers)
	}
	containers, err = ParsePodmanContainers([]byte(`[
		{"Id":"a","Image":"i","Names":["a"],"State":"running","Status":"Up 3 minutes (healthy)"},
		{"Id":"b","Image":"i","Names":["b"],"State":"running","Status":"Up 3 minutes (health: starting)"},
		{"Id":"c","Image":"i","Names":["c"],"State":"running","Status":"Up 3 minutes","Ports":[{"container_port":"80","ContainerPort":81}]}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if containers[0].GetHealthStatus() != "healthy" || containers[1].GetHealthStatus() != "starting" || containers[2].HealthStatus != nil {
		t.Fatalf("health = %v", containers)
	}
	if len(containers[2].GetPorts()) != 0 {
		t.Fatal("a present but non-numeric container_port must drop the port, as serde's or_else does")
	}
}

func TestOutputWithTimeoutKillsAStalledCommand(t *testing.T) {
	start := time.Now()
	_, err := OutputWithTimeout(exec.Command("sleep", "5"), 100*time.Millisecond)
	if !errors.Is(err, ErrTimedOut) || time.Since(start) > 2*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
	output, err := OutputWithTimeout(exec.Command("sh", "-c", "echo out; echo err >&2; exit 3"), time.Second)
	if err != nil || output.Success || output.ExitCode != 3 || string(output.Stdout) != "out\n" || string(output.Stderr) != "err\n" {
		t.Fatalf("output = %+v, err = %v", output, err)
	}
	if PodmanFailure(ErrTimedOut) != "Podman did not finish in time." || PodmanFailure(errors.New("x")) != "Podman is unavailable." {
		t.Fatal("podman failure texts changed")
	}
}

func TestLossyReplacesMaximalInvalidSubsequences(t *testing.T) {
	for input, want := range map[string]string{
		"ok":                "ok",
		"a\xe2\x82b":        "a�b",
		"\xff\xfe":          "��",
		"\xf0\x9f\x98":      "�",
		"\xed\xa0\x80":      "���",
		"x\xc3":             "x�",
		"\xe0\x80\x80":      "���",
		"caf\xc3\xa9 \xc3(": "café �(",
	} {
		if got := Lossy([]byte(input)); got != want {
			t.Errorf("Lossy(%q) = %q, want %q", input, got, want)
		}
	}
	if TruncateChars("héllo", 2) != "hé" || TruncateChars("hi", 5) != "hi" {
		t.Fatal("TruncateChars")
	}
}

func TestIPv4HelpersMatchRust(t *testing.T) {
	if !IPv4InCIDR("10.0.1.5", "10.0.0.0/16") || IPv4InCIDR("10.1.0.1", "10.0.0.0/16") || !IPv4InCIDR("1.2.3.4", "0.0.0.0/0") ||
		IPv4InCIDR("10.0.0.1", "10.0.0.0/33") || IPv4InCIDR("010.0.0.1", "10.0.0.0/8") || !IPv4InCIDR("10.0.0.1", "10.0.0.0/+8") {
		t.Fatal("IPv4InCIDR")
	}
	if network, ok := IPv4Network("10.0.1.5/16"); !ok || network != "10.0.0.0/16" {
		t.Fatalf("IPv4Network = %q, %v", network, ok)
	}
	if network, ok := IPv4Network("10.0.1.5/0"); !ok || network != "0.0.0.0/0" {
		t.Fatalf("IPv4Network /0 = %q, %v", network, ok)
	}
	if !ValidStackServiceName("web_api") || ValidStackServiceName("_web") || ValidDiscoveryLabel("a.b") {
		t.Fatal("labels")
	}
}
