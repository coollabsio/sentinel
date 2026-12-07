package images

// image.prune.v1 removes the images that no container uses, except the
// images that Coolify keeps for rollbacks and the infrastructure images, and
// the coolify-build-* containers of builds that ended (decision 0027 of
// Coolify). It never touches volumes, networks, or the BuildKit cache.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

const (
	maxKeep              = 2048
	maxReference         = 512
	maxRunningBuilds     = 64
	buildContainerPrefix = "coolify-build-"
	// sentinelHostRepository: install and upgrade copy the Sentinel binary
	// out of this image. The newest one stays, so a repair needs no pull.
	sentinelHostRepository = "ghcr.io/coollabsio/sentinel-host"
)

type imageRecord struct {
	ID          *string  `json:"Id"`
	Names       []string `json:"Names"`
	RepoDigests []string `json:"RepoDigests"`
	Digest      string   `json:"Digest"`
	Created     int64    `json:"Created"`
}

type containerRecord struct {
	Names   []string `json:"Names"`
	ImageID string   `json:"ImageID"`
	State   string   `json:"State"`
}

func (i *imageRecord) id() string {
	if i.ID == nil {
		return ""
	}
	return *i.ID
}

// label is a name, else a digest reference, else the ID.
func (i *imageRecord) label() string {
	if len(i.Names) > 0 {
		return i.Names[0]
	}
	if len(i.RepoDigests) > 0 {
		return i.RepoDigests[0]
	}
	return "sha256:" + i.id()
}

func (i *imageRecord) hasRepository(repo string) bool {
	for _, reference := range slices.Concat(i.Names, i.RepoDigests) {
		if repository(reference) == repo {
			return true
		}
	}
	return false
}

func validatePrune(request *controlv1.ImagePruneRequest) error {
	if len(request.GetKeep()) > maxKeep || slices.ContainsFunc(request.GetKeep(), func(v string) bool { return !validReference(v) }) {
		return errors.New("The keep list of the image cleanup is invalid.")
	}
	running := request.GetRunningBuildContainers()
	if len(running) > maxRunningBuilds || slices.ContainsFunc(running, func(n string) bool { return !validBuildContainer(n) }) {
		return errors.New("The running build containers of the image cleanup are invalid.")
	}
	return nil
}

func validReference(value string) bool {
	return len(value) >= 1 && len(value) <= maxReference && value[0] != '-' && onlyChars(value, "._:/@-")
}

// onlyChars reports whether value has only ASCII letters, digits and the
// bytes of extra.
func onlyChars(value, extra string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isASCIIAlphanumeric(c) && !strings.ContainsRune(extra, rune(c)) {
			return false
		}
	}
	return true
}

func validBuildContainer(name string) bool {
	id, ok := strings.CutPrefix(name, buildContainerPrefix)
	return ok && len(id) >= 1 && len(id) <= 128 && onlyChars(id, "_-")
}

// repository is the repository of a reference, without its tag or digest.
func repository(reference string) string {
	withoutDigest, _, _ := strings.Cut(reference, "@")
	if colon := strings.LastIndexByte(withoutDigest, ':'); colon >= 0 && !strings.Contains(withoutDigest[colon:], "/") {
		return withoutDigest[:colon]
	}
	return withoutDigest
}

// normalize is the Podman form of a reference: nginx is
// docker.io/library/nginx:latest.
func normalize(reference string) string {
	name, digest, hasDigest := strings.Cut(reference, "@")
	colon := strings.LastIndexByte(name, ':')
	hasTag := colon >= 0 && !strings.Contains(name[colon:], "/")
	first, _, hasSlash := strings.Cut(name, "/")
	var qualified string
	switch {
	case hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost"):
		qualified = name
	case hasSlash:
		qualified = "docker.io/" + name
	default:
		qualified = "docker.io/library/" + name
	}
	switch {
	case hasDigest:
		return qualified + "@" + digest
	case hasTag:
		return qualified
	default:
		return qualified + ":latest"
	}
}

func digestOf(reference string) (string, bool) {
	_, digest, ok := strings.Cut(reference, "@")
	return digest, ok
}

func hasDigest(references []string, digest string) bool {
	return slices.ContainsFunc(references, func(reference string) bool {
		d, ok := digestOf(reference)
		return ok && d == digest
	})
}

func matches(image *imageRecord, keep string) bool {
	if id, ok := strings.CutPrefix(keep, "sha256:"); ok && !strings.Contains(keep, "/") {
		return (len(id) >= 12 && strings.HasPrefix(image.id(), id)) ||
			image.Digest == keep ||
			hasDigest(image.RepoDigests, keep)
	}
	if digest, ok := digestOf(keep); ok {
		return image.Digest == digest || hasDigest(slices.Concat(image.RepoDigests, image.Names), digest)
	}
	wanted := normalize(keep)
	return slices.ContainsFunc(image.Names, func(name string) bool { return normalize(name) == wanted })
}

type removal struct {
	id    string
	label string
	names int
}

type prunePlan struct {
	removeImages     []removal
	removeContainers []string
	keptImages       uint32
}

// planPrune decides what to remove. containers is the state after the build
// containers are removed; removeContainers comes from the state before.
func planPrune(images []imageRecord, containers []containerRecord, request *controlv1.ImagePruneRequest) prunePlan {
	var plan prunePlan
	for _, container := range containers {
		if container.State == "running" || len(container.Names) == 0 {
			continue
		}
		name := container.Names[0]
		if strings.HasPrefix(name, buildContainerPrefix) && !slices.Contains(request.GetRunningBuildContainers(), name) {
			plan.removeContainers = append(plan.removeContainers, name)
		}
	}
	used := map[string]bool{}
	for _, container := range containers {
		if len(container.Names) == 0 || !slices.Contains(plan.removeContainers, container.Names[0]) {
			used[container.ImageID] = true
		}
	}
	// The newest sentinel-host image; the last one wins a tie, like Rust's
	// max_by_key.
	var newestHost *imageRecord
	for i := range images {
		image := &images[i]
		if image.hasRepository(sentinelHostRepository) && (newestHost == nil || image.Created >= newestHost.Created) {
			newestHost = image
		}
	}
	keep := append(slices.Clone(request.GetKeep()), host.BuildkitImage)
	for i := range images {
		image := &images[i]
		kept := used[image.id()] ||
			(newestHost != nil && newestHost.id() == image.id()) ||
			slices.ContainsFunc(keep, func(reference string) bool { return matches(image, reference) })
		if kept {
			plan.keptImages++
		} else {
			plan.removeImages = append(plan.removeImages, removal{id: image.id(), label: image.label(), names: len(image.Names)})
		}
	}
	return plan
}

var errUnreadableImageList = errors.New("Podman returned an image list that Sentinel cannot read.")

func decodeImages(data []byte) ([]imageRecord, error) {
	var images []imageRecord
	if json.Unmarshal(data, &images) != nil || images == nil {
		return nil, errUnreadableImageList
	}
	for _, image := range images {
		if image.ID == nil {
			return nil, errUnreadableImageList
		}
	}
	return images, nil
}

func decodeContainers(data []byte) ([]containerRecord, error) {
	var containers []containerRecord
	if json.Unmarshal(data, &containers) != nil || containers == nil {
		return nil, errUnreadableImageList
	}
	return containers, nil
}

func podmanJSON[T any](podman string, decode func([]byte) (T, error), args ...string) (T, error) {
	var zero T
	output, err := host.OutputWithTimeout(exec.Command(podman, args...), host.PodmanQueryTimeout)
	if err != nil {
		return zero, errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return zero, errors.New(stderrMessage(output, "Podman could not list the images."))
	}
	return decode(output.Stdout)
}

func podmanRun(podman string, args ...string) (*host.Output, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, args...), host.PodmanQueryTimeout)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	return output, nil
}

func stderrMessage(output *host.Output, fallback string) string {
	message := host.TrimmedLossy(output.Stderr)
	if message == "" {
		return fallback
	}
	return host.TruncateChars(message, 500)
}

func rootAvailable() *uint64 {
	for _, disk := range host.Disks() {
		if disk.MountPoint == "/" {
			return &disk.Available
		}
	}
	return nil
}

func prune(podman string, request *controlv1.ImagePruneRequest) (*controlv1.ImagePruneResult, error) {
	if err := validatePrune(request); err != nil {
		return nil, err
	}
	before := rootAvailable()
	containers, err := podmanJSON(podman, decodeContainers, "ps", "--all", "--format", "json")
	if err != nil {
		return nil, err
	}
	images, err := podmanJSON(podman, decodeImages, "images", "--format", "json")
	if err != nil {
		return nil, err
	}
	planned := planPrune(images, containers, request)

	skipped := []string{}
	removedContainers := []string{}
	for _, name := range planned.removeContainers {
		// Without --force: Podman refuses a container that started in between.
		output, err := podmanRun(podman, "rm", name)
		if err != nil {
			return nil, err
		}
		if output.Success {
			removedContainers = append(removedContainers, name)
		} else {
			skipped = append(skipped, fmt.Sprintf("%s: %s", name, stderrMessage(output, "not removed")))
		}
	}
	// A container that was not removed still uses its image.
	containers, err = podmanJSON(podman, decodeContainers, "ps", "--all", "--format", "json")
	if err != nil {
		return nil, err
	}
	planned = planPrune(images, containers, request)

	removedImages := []string{}
	for _, image := range planned.removeImages {
		// An image with several names needs an untag first; rmi without
		// --force refuses it, and --force would also remove containers.
		if image.names > 1 {
			if _, err := podmanRun(podman, "untag", image.id); err != nil {
				return nil, err
			}
		}
		output, err := podmanRun(podman, "rmi", image.id)
		if err != nil {
			return nil, err
		}
		if output.Success {
			removedImages = append(removedImages, image.label)
		} else {
			skipped = append(skipped, fmt.Sprintf("%s: %s", image.label, stderrMessage(output, "not removed")))
		}
	}
	after := rootAvailable()
	var freed uint64
	if before != nil && after != nil && *after > *before {
		freed = *after - *before
	}
	return &controlv1.ImagePruneResult{
		FreedBytes:         freed,
		RemovedImages:      removedImages,
		RemovedContainers:  removedContainers,
		KeptImages:         planned.keptImages,
		Skipped:            skipped,
		DiskAvailableBytes: after,
	}, nil
}
