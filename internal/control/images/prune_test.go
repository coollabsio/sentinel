package images

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func image(id string, names, digests []string, created int64) imageRecord {
	record := imageRecord{ID: &id, Names: names, RepoDigests: digests, Created: created}
	if len(digests) > 0 {
		record.Digest, _ = digestOf(digests[0])
	}
	return record
}

func container(name, imageID, state string) containerRecord {
	return containerRecord{Names: []string{name}, ImageID: imageID, State: state}
}

func pruneRequest(keep, running []string) *controlv1.ImagePruneRequest {
	return &controlv1.ImagePruneRequest{Keep: keep, RunningBuildContainers: running}
}

func removedIDs(plan prunePlan) []string {
	ids := []string{}
	for _, image := range plan.removeImages {
		ids = append(ids, image.id)
	}
	return ids
}

const (
	oldDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func TestNormalizesDockerHubReferences(t *testing.T) {
	for reference, want := range map[string]string{
		"nginx":                               "docker.io/library/nginx:latest",
		"nginx:alpine":                        "docker.io/library/nginx:alpine",
		"n8nio/n8n:2.10.2":                    "docker.io/n8nio/n8n:2.10.2",
		"registry.example:5443/app@sha256:aa": "registry.example:5443/app@sha256:aa",
		"localhost/app:abc":                   "localhost/app:abc",
		"localhost:5000/app":                  "localhost:5000/app:latest",
	} {
		if got := normalize(reference); got != want {
			t.Errorf("normalize(%q) = %q, want %q", reference, got, want)
		}
	}
	for reference, want := range map[string]string{
		"registry.example:5443/team/app:1@sha256:aa": "registry.example:5443/team/app",
		"registry.example:5443/app":                  "registry.example:5443/app",
	} {
		if got := repository(reference); got != want {
			t.Errorf("repository(%q) = %q, want %q", reference, got, want)
		}
	}
}

func TestKeepsUsedAndListedImagesAndRemovesTheOthers(t *testing.T) {
	images := []imageRecord{
		image("a1", []string{"docker.io/library/nginx:alpine"}, nil, 1),
		image("b2", []string{"registry.example:5443/app@sha256:2222"}, []string{"registry.example:5443/app@sha256:2222"}, 2),
		image("c3", []string{"registry.example:5443/app@sha256:1111"}, []string{"registry.example:5443/app@sha256:1111"}, 1),
		image("d4", nil, nil, 1),
		image("e5", []string{"docker.io/library/postgres:16-alpine"}, nil, 1),
		image("f6", []string{"localhost/app:old"}, nil, 1),
		image("aaaaaaaaaaaaaaaa", []string{"docker.io/library/redis:7"}, nil, 1),
	}
	containers := []containerRecord{
		container("coolify-app-main", "a1", "running"),
		container("coolify-db-main", "e5", "exited"),
	}
	plan := planPrune(images, containers, pruneRequest([]string{"registry.example:5443/app@sha256:2222", "sha256:aaaaaaaaaaaa"}, nil))
	if got := removedIDs(plan); !slices.Equal(got, []string{"c3", "d4", "f6"}) {
		t.Fatalf("removed = %v", got)
	}
	if plan.keptImages != 4 {
		t.Fatalf("kept = %d", plan.keptImages)
	}
}

func TestKeepsAnImageByItsTagOrAnyOfItsDigests(t *testing.T) {
	images := []imageRecord{
		image("a1", []string{"docker.io/library/nginx:alpine"}, nil, 1),
		image("b2", []string{"ghcr.io/coollabsio/coolify-builder@sha256:3333"}, []string{
			"ghcr.io/coollabsio/coolify-builder@sha256:4444",
			"ghcr.io/coollabsio/coolify-builder@sha256:3333",
		}, 1),
	}
	plan := planPrune(images, nil, pruneRequest([]string{"nginx:alpine", "ghcr.io/coollabsio/coolify-builder:main-1@sha256:4444"}, nil))
	if got := removedIDs(plan); len(got) != 0 {
		t.Fatalf("removed = %v", got)
	}
}

func TestAlwaysKeepsBuildkitAndTheNewestSentinelHost(t *testing.T) {
	buildkitDigest, _ := digestOf(host.BuildkitImage)
	images := []imageRecord{
		image("bk", nil, []string{"docker.io/moby/buildkit@" + buildkitDigest}, 1),
		image("zot", []string{"ghcr.io/project-zot/zot:v2.1.23"}, nil, 1),
		image("old-host", []string{"ghcr.io/coollabsio/sentinel-host:main-1"}, []string{"ghcr.io/coollabsio/sentinel-host@" + oldDigest}, 1),
		image("new-host", []string{"ghcr.io/coollabsio/sentinel-host@" + newDigest}, []string{"ghcr.io/coollabsio/sentinel-host@" + newDigest}, 2),
	}
	plan := planPrune(images, nil, pruneRequest(nil, nil))
	// The zot image of the removed built-in registry is not kept.
	if got := removedIDs(plan); !slices.Equal(got, []string{"zot", "old-host"}) {
		t.Fatalf("removed = %v", got)
	}
}

func TestRemovesEndedBuildContainersButNotRunningOrReportedOnes(t *testing.T) {
	images := []imageRecord{
		image("builder", []string{"ghcr.io/coollabsio/coolify-builder:1"}, nil, 1),
		image("other", []string{"docker.io/library/busybox:1"}, nil, 1),
	}
	containers := []containerRecord{
		container("coolify-build-a", "builder", "exited"),
		container("coolify-build-b", "builder", "created"),
		container("coolify-build-c", "other", "running"),
		container("coolify-app-main", "other", "exited"),
	}
	request := pruneRequest(nil, []string{"coolify-build-b"})
	plan := planPrune(images, containers, request)
	if !slices.Equal(plan.removeContainers, []string{"coolify-build-a"}) {
		t.Fatalf("containers = %v", plan.removeContainers)
	}
	if got := removedIDs(plan); len(got) != 0 {
		t.Fatalf("removed = %v", got)
	}
	after := []containerRecord{
		container("coolify-build-b", "other", "created"),
		container("coolify-build-c", "other", "running"),
	}
	if got := removedIDs(planPrune(images, after, request)); !slices.Equal(got, []string{"builder"}) {
		t.Fatalf("removed = %v", got)
	}
}

func TestValidatesTheRequest(t *testing.T) {
	if err := validatePrune(pruneRequest([]string{"nginx:alpine", "sha256:abc"}, []string{"coolify-build-1"})); err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"", "-rf", "nginx alpine", "nginx;id", "$(id)", strings.Repeat("a", 513)} {
		if validatePrune(pruneRequest([]string{keep}, nil)) == nil {
			t.Errorf("keep %q is accepted", keep)
		}
	}
	for _, name := range []string{"coolify-app-main", "coolify-build-", "coolify-build-a b"} {
		if validatePrune(pruneRequest(nil, []string{name})) == nil {
			t.Errorf("running %q is accepted", name)
		}
	}
	var many []string
	for index := range maxKeep + 1 {
		many = append(many, fmt.Sprintf("app:%d", index))
	}
	if validatePrune(pruneRequest(many, nil)) == nil {
		t.Fatal("a keep list above the limit is accepted")
	}
}

func TestReadsPodmanJson(t *testing.T) {
	images, err := decodeImages([]byte(`[{"Id":"abc","Names":null,"RepoDigests":["r@sha256:1"],"Digest":"sha256:1","Size":5,"Created":3}]`))
	if err != nil {
		t.Fatal(err)
	}
	if got := images[0].label(); got != "r@sha256:1" {
		t.Fatal(got)
	}
	containers, err := decodeContainers([]byte(`[{"Names":["coolify-buildkitd"],"ImageID":"abc","State":"running","Image":"x"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if containers[0].ImageID != "abc" {
		t.Fatal(containers[0].ImageID)
	}
}
