package docker

import "testing"

func summary() ContainerSummary {
	return ContainerSummary{ID: "abcdef0123456789", Labels: map[string]string{}}
}

func TestPrefersCoolifyNameLabel(t *testing.T) {
	c := summary()
	c.Names = []string{"/docker-name"}
	c.Labels["coolify.name"] = "my-app"
	if got := c.DisplayName(); got != "my-app" {
		t.Fatalf("got %q", got)
	}
}

func TestFallsBackToDockerNameWithoutLeadingSlash(t *testing.T) {
	c := summary()
	c.Names = []string{"/docker-name"}
	if got := c.DisplayName(); got != "docker-name" {
		t.Fatalf("got %q", got)
	}
}

func TestFallsBackToTruncatedId(t *testing.T) {
	if got := summary().DisplayName(); got != "abcdef012345" {
		t.Fatalf("got %q", got)
	}
}

func TestIgnoresEmptyLabelAndEmptyName(t *testing.T) {
	c := summary()
	c.Labels["coolify.name"] = ""
	c.Names = []string{""}
	if got := c.DisplayName(); got != "abcdef012345" {
		t.Fatalf("got %q", got)
	}
}
