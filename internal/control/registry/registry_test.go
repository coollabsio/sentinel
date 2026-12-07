package registry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginAuthFile(t *testing.T) {
	want := "{\n  \"auths\": {\n    \"ghcr.io\": {\n      \"auth\": \"dXNlcjpwJjw+XCI=\"\n    }\n  }\n}"
	if got := string(LoginAuthFile("ghcr.io", "user", `p&<>\"`)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	want = "{\n  \"auths\": {\n    \"docker.io\": {\n      \"auth\": \"dTpw\"\n    },\n    \"https://index.docker.io/v1/\": {\n      \"auth\": \"dTpw\"\n    }\n  }\n}"
	if got := string(LoginAuthFile("docker.io", "u", "p")); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestImageRegistryHost(t *testing.T) {
	for image, want := range map[string]string{
		"nginx":                                "docker.io",
		"nginx:1.27":                           "docker.io",
		"library/nginx":                        "docker.io",
		"GHCR.IO/coollabsio/sentinel:latest":   "ghcr.io",
		"registry.example.com:5000/app@sha256": "registry.example.com:5000",
		"localhost/app:1":                      "localhost",
		"LOCALHOST/app:1":                      "docker.io",
		"host:5000/app":                        "host:5000",
		"index.docker.io/library/nginx":        "docker.io",
		"Registry-1.Docker.IO/library/nginx":   "docker.io",
		"registry.hub.docker.com/library/x":    "docker.io",
	} {
		if got := ImageRegistryHost(image); got != want {
			t.Errorf("%s: got %s, want %s", image, got, want)
		}
	}
}

func TestValidateLogin(t *testing.T) {
	if used, err := ValidateLogin("", ""); used || err != nil {
		t.Errorf("no login: %v, %v", used, err)
	}
	if used, err := ValidateLogin("user", "pä ss"); !used || err != nil {
		t.Errorf("login: %v, %v", used, err)
	}
	for _, login := range [][2]string{
		{"user", ""},
		{"", "password"},
		{"us:er", "password"},
		{strings.Repeat("u", 256), "password"},
		{"user", strings.Repeat("p", 8_193)},
		{"user\n", "password"},
		{"user", "pass\x7f"},
		{"user", "pass\u0085"},
	} {
		if _, err := ValidateLogin(login[0], login[1]); err == nil || err.Error() != "The registry login is invalid." {
			t.Errorf("%q: got %v", login, err)
		}
	}
	if used, err := ValidateLogin(strings.Repeat("u", 255), strings.Repeat("p", 8_192)); !used || err != nil {
		t.Errorf("longest login: %v, %v", used, err)
	}
}

func TestStderrOr(t *testing.T) {
	if got := StderrOr([]byte(" \n"), "fallback"); got != "fallback" {
		t.Errorf("got %q", got)
	}
	if got := StderrOr([]byte("\n error \xff\n"), "fallback"); got != "error �" {
		t.Errorf("got %q", got)
	}
	if got := StderrOr([]byte(strings.Repeat("é", 2_001)), "fallback"); got != strings.Repeat("é", 2_000) {
		t.Errorf("got %d characters", len([]rune(got)))
	}
}

func TestRemoveBuiltinRegistryRemovesItsFilesContainerAndVolume(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	log := filepath.Join(bin, "log")
	podman := filepath.Join(bin, "podman")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\n" +
		"case \"$*\" in \"volume exists coolify-registry\") exit 1;; esac\n"
	if err := os.WriteFile(podman, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"etc/coolify/registry/data", "etc/coolify/builder/docker"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/coolify/builder/registry-ca.crt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	RemoveBuiltinRegistry(root, podman)

	for _, path := range oldRegistryPaths {
		if _, err := os.Lstat(filepath.Join(root, path)); !os.IsNotExist(err) {
			t.Errorf("%s remains: %v", path, err)
		}
	}
	calls, _ := os.ReadFile(log)
	want := "container exists coolify-registry\nvolume exists coolify-registry\n" +
		"rm --force --ignore coolify-registry\nvolume rm --force coolify-registry\n"
	if string(calls) != want {
		t.Errorf("podman calls\n%s", calls)
	}
}
