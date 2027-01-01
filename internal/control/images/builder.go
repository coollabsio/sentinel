package images

// Image builds on this Node (decision 0006).
//
// builder.reconcile.v1 runs rootless BuildKit as the coolify-buildkitd
// container. Its uid range starts at host.BuildUIDBase, so no process of a
// build runs as a real host user. image.build.v1 starts one
// coolify-build-<id> container with the same uid range; it clones the commit
// and builds through the BuildKit socket. Coolify follows it with
// container.list and container.logs, so a build never holds the command
// executor.
//
// A build targets a localhost/ image or a tag in an external registry. For
// a localhost/ image, the build writes a docker archive to a per-build
// directory, and image.load.v1 loads it into the Podman store. Other Nodes
// fetch it from there (image transfer).

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/registry"
	"github.com/coollabsio/sentinel/protocol/controlv1"
)

const (
	buildkitContainer = "coolify-buildkitd"
	buildkitVolume    = "coolify-buildkit"
	// buildUser is the rootless BuildKit user (container uid 1000).
	buildUser  uint32 = 1_000
	builderDir        = "etc/coolify/builder"
	// socketDir is persistent, so the socket mount exists again after a
	// reboot.
	socketDir = "var/lib/coolify/builder/run"
	// buildInputDir is a host tmpfs for the inputs of a running build that
	// must not reach the disk: the Git credential (decision 0011), the push
	// login, the build-time variables (decision 0012), and an inline
	// Dockerfile.
	buildInputDir = "run/coolify-build-git"
	// gitCredentialMount is where the build container sees the credential
	// files, read-only.
	gitCredentialMount = "/run/coolify-git"
	// buildInputMount is where the build container sees the variables and
	// an inline Dockerfile, read-only. Matches the entrypoint.
	buildInputMount          = "/run/coolify-build"
	buildArgsDir             = "args"
	buildSecretsDir          = "secrets"
	inlineDockerfileDir      = "dockerfile"
	maxBuildVariables        = 128
	maxBuildVariableBytes    = 64 * 1024
	maxInlineDockerfileBytes = 128 * 1024
	maxKnownHostsBytes       = 128 * 1024
	apparmorProfile          = "coolify-buildkit"
	apparmorProfilePath      = "etc/apparmor.d/coolify-buildkit"
	defaultCachePercent      = 20
	// defaultMemoryPercent of the Node's memory goes to BuildKit when
	// Coolify sends no limit (decision 0035 of Coolify).
	defaultMemoryPercent = 50
	minMemoryLimit       = 256 * 1024 * 1024
	// buildkitCPUShares is half of the default CPU weight: builds use idle
	// CPU, and workloads get the CPU first when the Node is busy.
	buildkitCPUShares = "512"
	buildkitPidsLimit = "4096"
	// The build container only clones, prepares, and calls buildctl. The
	// RUN steps run in BuildKit.
	buildContainerMemory    = "1g"
	buildContainerCPUs      = "1"
	buildContainerPidsLimit = "1024"
	builderBusy             = "The builder is busy."
	// outputDir has one directory per local build. It holds the docker
	// archive until image.load.v1 loads it.
	outputDir = "var/lib/coolify/builder/out"
	// outputMount is where the build container writes the archive. Matches
	// the entrypoint.
	outputMount = "/coolify/out"
	archiveFile = "image.tar"
	// staleOutputAge: a build output that no build loaded after this time
	// is removed.
	staleOutputAge = 24 * time.Hour

	pushLoginFile   = "push-config.json"
	pushLoginMount  = "/run/coolify-push"
	imageLoginFile  = "image-config.json"
	imageLoginMount = "/run/coolify-image"
)

func socketPath(root string) string { return filepath.Join(root, socketDir) }

func buildOutputDir(root, buildID string) string {
	return filepath.Join(root, outputDir, buildID)
}

func isLocalImage(image string) bool { return strings.HasPrefix(image, host.LocalImagePrefix) }

func uidMap() []string {
	m := fmt.Sprintf("0:%d:%d", host.BuildUIDBase, host.BuildUIDCount)
	return []string{"--uidmap", m, "--gidmap", m}
}

func buildkitdConfig(maxUsedSpaceBytes uint64) string {
	reserved := min(maxUsedSpaceBytes/4, 10*1024*1024*1024)
	// BuildKit removes cache until 10% of the disk is free, so the cache
	// never fills the disk of the workloads.
	return fmt.Sprintf("[worker.oci]\n  gc = true\n  maxUsedSpace = \"%d\"\n  reservedSpace = \"%d\"\n  minFreeSpace = \"10%%\"\n", maxUsedSpaceBytes, reserved)
}

// ensureApparmorProfile: Ubuntu 24.04 blocks unprivileged user namespaces
// through AppArmor. The profile allows them for BuildKit only; it does not
// change the host sysctl. It reports whether the container must use it.
func ensureApparmorProfile(root string) (bool, error) {
	if _, err := os.Stat(filepath.Join(root, "sys/kernel/security/apparmor")); err != nil {
		return false, nil
	}
	profile := "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile " + apparmorProfile + " flags=(unconfined) {\n  userns,\n}\n"
	path := filepath.Join(root, apparmorProfilePath)
	changed, err := host.WriteIfChanged(path, []byte(profile), 0o644)
	if err != nil {
		return false, err
	}
	loaded := false
	if profiles, err := os.ReadFile(filepath.Join(root, "sys/kernel/security/apparmor/profiles")); err == nil && utf8.Valid(profiles) {
		for line := range strings.Lines(string(profiles)) {
			if strings.HasPrefix(line, apparmorProfile+" ") {
				loaded = true
				break
			}
		}
	}
	if changed || !loaded {
		if err := host.Run(exec.Command("apparmor_parser", "-r", path), "AppArmor could not load the BuildKit profile."); err != nil {
			return false, err
		}
	}
	return true, nil
}

func removeApparmorProfile(root string) {
	path := filepath.Join(root, apparmorProfilePath)
	if _, err := os.Stat(path); err == nil {
		_, _ = host.OutputWithTimeout(exec.Command("apparmor_parser", "-R", path), host.PodmanQueryTimeout)
		_ = os.Remove(path)
	}
}

func rootDiskBytes() uint64 {
	for _, disk := range host.Disks() {
		if disk.MountPoint == "/" {
			return disk.Total
		}
	}
	return 0
}

// hostMemoryBytes is MemTotal, like sysinfo's total_memory.
func hostMemoryBytes() uint64 {
	data, _ := os.ReadFile("/proc/meminfo")
	for line := range strings.Lines(string(data)) {
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				kib, _ := strconv.ParseUint(fields[0], 10, 64)
				return kib * 1024
			}
		}
	}
	return 0
}

// buildkitMemoryLimit is the requested value, or 50% of the Node.
func buildkitMemoryLimit(requested, hostMemory uint64) (uint64, error) {
	limit := requested
	if requested == 0 {
		limit = hostMemory * defaultMemoryPercent / 100
	}
	if limit < minMemoryLimit || (hostMemory > 0 && limit > hostMemory) {
		return 0, errors.New("The memory limit of the builder must be between 256 MiB and the memory of the Node.")
	}
	return limit, nil
}

// buildkitCPUs is --cpus of BuildKit, or "" without a limit.
func buildkitCPUs(millis uint32, hostCPUs int) (string, error) {
	if millis == 0 {
		return "", nil
	}
	if millis < 100 || uint64(millis) > uint64(hostCPUs)*1000 {
		return "", errors.New("The CPU limit of the builder must be between 0.1 and the CPUs of the Node.")
	}
	return fmt.Sprintf("%d.%03d", millis/1000, millis%1000), nil
}

// buildkitLimitArguments are the arguments of `podman run` that limit
// coolify-buildkitd. cpus "" sets no CPU limit.
func buildkitLimitArguments(memoryLimit uint64, cpus string) []string {
	limit := strconv.FormatUint(memoryLimit, 10)
	arguments := []string{
		"--memory", limit,
		// No swap above the limit: the kernel stops BuildKit instead of
		// slowing down the workloads of the Node.
		"--memory-swap", limit,
		"--cpu-shares", buildkitCPUShares,
		"--pids-limit", buildkitPidsLimit,
	}
	if cpus != "" {
		arguments = append(arguments, "--cpus", cpus)
	}
	return arguments
}

// runningBuilds are the names of the build containers that run now.
func runningBuilds(podman string) ([]string, error) {
	output, err := host.OutputWithTimeout(
		exec.Command(podman, "ps", "--filter", "label="+host.BuildLabel, "--format", "{{.Names}}"),
		host.PodmanQueryTimeout,
	)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return nil, errors.New(registry.StderrOr(output.Stderr, "Podman could not list the builds."))
	}
	var names []string
	for _, line := range rustLines(host.Lossy(output.Stdout)) {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// rustLines splits like Rust's str::lines: on \n, without a final empty
// line, and with a trailing \r removed.
func rustLines(s string) []string {
	var lines []string
	for line := range strings.Lines(s) {
		line = strings.TrimSuffix(line, "\n")
		lines = append(lines, strings.TrimSuffix(line, "\r"))
	}
	return lines
}

// builderHasSlot reports whether a build may start: fewer than max other
// builds run. 0 does not check.
func builderHasSlot(running []string, ownName string, max uint32) bool {
	if max == 0 {
		return true
	}
	others := 0
	for _, name := range running {
		if name != ownName {
			others++
		}
	}
	return others < int(max)
}

func containerRunning(podman, name string) bool {
	output, err := host.OutputWithTimeout(
		exec.Command(podman, "container", "inspect", "--format", "{{.State.Running}}", name),
		host.PodmanQueryTimeout,
	)
	return err == nil && output.Success && host.TrimmedLossy(output.Stdout) == "true"
}

func ownByBuildUser(path string) error {
	id := int(host.BuildUIDBase + buildUser)
	if os.Chown(path, id, id) != nil {
		return errors.New("The builder files could not be given to the build user.")
	}
	return nil
}

func reconcileBuilder(root, podman string, request *controlv1.BuilderReconcileRequest) (*controlv1.BuilderReconcileResult, error) {
	if !request.GetEnabled() {
		if err := registry.RemoveContainerAndVolume(podman, buildkitContainer, buildkitVolume); err != nil {
			return nil, err
		}
		removeApparmorProfile(root)
		for _, dir := range []string{filepath.Join(root, builderDir), socketPath(root)} {
			if err := os.RemoveAll(dir); err != nil {
				return nil, errors.New("The builder files could not be removed.")
			}
		}
		return &controlv1.BuilderReconcileResult{}, nil
	}

	apparmor, err := ensureApparmorProfile(root)
	if err != nil {
		return nil, err
	}
	maxUsedSpace := request.GetMaxUsedSpaceBytes()
	if maxUsedSpace == 0 {
		maxUsedSpace = rootDiskBytes() * defaultCachePercent / 100
	}
	if maxUsedSpace < 1024*1024*1024 {
		return nil, errors.New("The build cache limit must be at least 1 GiB.")
	}

	memoryLimit, err := buildkitMemoryLimit(request.GetMemoryLimitBytes(), hostMemoryBytes())
	if err != nil {
		return nil, err
	}
	cpus, err := buildkitCPUs(request.GetCpuLimitMillis(), runtime.GOMAXPROCS(0))
	if err != nil {
		return nil, err
	}
	limits := buildkitLimitArguments(memoryLimit, cpus)

	dir := filepath.Join(root, builderDir)
	config := buildkitdConfig(maxUsedSpace)
	configPath := filepath.Join(dir, "buildkitd.toml")
	if _, err := host.WriteIfChanged(configPath, []byte(config), 0o644); err != nil {
		return nil, err
	}
	sockets := socketPath(root)
	if os.MkdirAll(sockets, 0o777) != nil {
		return nil, errors.New("The BuildKit socket directory could not be created.")
	}
	if err := ownByBuildUser(sockets); err != nil {
		return nil, err
	}

	fingerprint := []byte(config + host.BuildkitImage)
	if apparmor {
		fingerprint = append(fingerprint, 1)
	} else {
		fingerprint = append(fingerprint, 0)
	}
	fingerprint = append(fingerprint, strings.Join(limits, " ")...)
	configHash := host.Hash(fingerprint)
	result := &controlv1.BuilderReconcileResult{
		Enabled:          true,
		Running:          true,
		ApparmorProfile:  apparmor,
		MemoryLimitBytes: memoryLimit,
	}
	if registry.RunningWithHash(podman, buildkitContainer, configHash) {
		return result, nil
	}
	// A replace stops every build in BuildKit. A running BuildKit keeps its
	// old settings until its builds end; Coolify starts no new build on this
	// Node meanwhile and reconciles again.
	if containerRunning(podman, buildkitContainer) {
		builds, err := runningBuilds(podman)
		if err != nil {
			return nil, err
		}
		if len(builds) > 0 {
			result.ReplacePending = true
			return result, nil
		}
	}
	arguments := []string{
		"run", "--detach", "--replace", "--pull", "missing",
		"--name", buildkitContainer,
		"--restart", "always",
		"--label", "coolify.managed=true",
		"--label", registry.ServiceLabel + "=buildkitd",
		"--label", registry.ConfigHashLabel + "=" + configHash,
		// Pulls of base images use the resolver and routes of the host.
		"--network", "host",
	}
	arguments = append(arguments, uidMap()...)
	arguments = append(arguments, limits...)
	arguments = append(arguments,
		"--security-opt", "seccomp=unconfined",
		"--security-opt", "systempaths=unconfined",
		"--device", "/dev/fuse",
	)
	if apparmor {
		arguments = append(arguments, "--security-opt", "apparmor="+apparmorProfile)
	}
	arguments = append(arguments,
		"--volume", buildkitVolume+":/home/user/.local/share/buildkit",
		"--volume", sockets+":/run/buildkit",
		"--volume", configPath+":/etc/coolify/buildkitd.toml:ro",
		host.BuildkitImage,
		"--addr", "unix:///run/buildkit/buildkitd.sock",
		"--config", "/etc/coolify/buildkitd.toml",
	)
	output, err := host.OutputWithTimeout(exec.Command(podman, arguments...), host.PodmanDeployTimeout)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return nil, errors.New(registry.StderrOr(output.Stderr, "Podman could not start BuildKit."))
	}
	return result, nil
}

func buildContainerName(buildID string) string { return buildContainerPrefix + buildID }

// buildInputPath is one directory per build under the host /run (tmpfs),
// so an input never reaches the disk and is gone after a reboot.
func buildInputPath(root, buildID string) string {
	return filepath.Join(root, buildInputDir, buildID)
}

// createInputDir creates the 0700 input directory of a build, or one of its
// subdirectories, which the build container mounts and so belongs to the
// build user.
func createInputDir(path string, ownedByBuildUser bool) error {
	if os.MkdirAll(path, 0o700) != nil {
		return errors.New("The build inputs could not be written.")
	}
	if ownedByBuildUser {
		return ownByBuildUser(path)
	}
	return nil
}

// writeInputFile writes one new file, 0600 and owned by the build user.
func writeInputFile(path string, contents []byte) error {
	failure := errors.New("The build inputs could not be written.")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return failure
	}
	_, err = file.Write(contents)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return failure
	}
	return ownByBuildUser(path)
}

// writeBuildInputs writes every input of a build to its directory on tmpfs.
// It reports whether the build has one, so the caller deletes them when the
// build ends.
func writeBuildInputs(root string, request *controlv1.ImageBuildRequest) (bool, error) {
	removeBuildInputs(root, request.GetBuildId())
	dir := buildInputPath(root, request.GetBuildId())
	credential, err := gitCredentialOf(request)
	if err != nil {
		return false, err
	}
	wrote := false
	write := func(relative string, contents []byte) error {
		if err := createInputDir(dir, false); err != nil {
			return err
		}
		wrote = true
		return writeInputFile(filepath.Join(dir, relative), contents)
	}
	for _, file := range credential.files() {
		if err := write(file.name, []byte(file.contents)); err != nil {
			return wrote, err
		}
	}
	if request.GetPushUsername() != "" {
		auth := registry.LoginAuthFile(registry.ImageRegistryHost(request.GetPushImage()), request.GetPushUsername(), request.GetPushPassword())
		if err := write(pushLoginFile, auth); err != nil {
			return wrote, err
		}
	}
	if request.GetImageUsername() != "" {
		auth := registry.LoginAuthFile(registry.ImageRegistryHost(request.GetImage()), request.GetImageUsername(), request.GetImagePassword())
		if err := write(imageLoginFile, auth); err != nil {
			return wrote, err
		}
	}
	for _, kind := range []struct {
		subdir    string
		variables map[string]string
	}{
		{buildArgsDir, request.GetBuildArgs()},
		{buildSecretsDir, request.GetBuildSecrets()},
	} {
		if len(kind.variables) == 0 {
			continue
		}
		if err := createInputDir(dir, false); err != nil {
			return wrote, err
		}
		if err := createInputDir(filepath.Join(dir, kind.subdir), true); err != nil {
			return wrote, err
		}
		for _, key := range slices.Sorted(maps.Keys(kind.variables)) {
			if err := write(kind.subdir+"/"+key, []byte(kind.variables[key])); err != nil {
				return wrote, err
			}
		}
	}
	if content := request.GetDockerfileContent(); content != "" {
		if err := createInputDir(dir, false); err != nil {
			return wrote, err
		}
		if err := createInputDir(filepath.Join(dir, inlineDockerfileDir), true); err != nil {
			return wrote, err
		}
		if err := write(inlineDockerfileDir+"/Dockerfile", []byte(content)); err != nil {
			return wrote, err
		}
	}
	return wrote, nil
}

func removeBuildInputs(root, buildID string) {
	if err := os.RemoveAll(buildInputPath(root, buildID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("could not remove the Git credential of a build", "error", err, "build_id", buildID)
	}
}

// removeBuildInputsAfterBuild deletes the inputs of a build once its
// container no longer runs: it exited, was stopped (a cancel), or was
// removed. `podman wait` returns at once for a container that is gone.
func removeBuildInputsAfterBuild(root, podman, buildID string) {
	go func() {
		_ = exec.Command(podman, "wait", buildContainerName(buildID)).Run()
		removeBuildInputs(root, buildID)
	}()
}

// removeBuildInputsAfterBuilds watches the inputs that an earlier Sentinel
// process wrote, so they are deleted when their builds end.
func removeBuildInputsAfterBuilds(root, podman string) {
	entries, err := os.ReadDir(filepath.Join(root, buildInputDir))
	if err != nil {
		return
	}
	for _, entry := range entries {
		removeBuildInputsAfterBuild(root, podman, entry.Name())
	}
}

func buildArguments(root string, request *controlv1.ImageBuildRequest) []string {
	inputs := buildInputPath(root, request.GetBuildId())
	arguments := []string{
		"run", "--detach", "--pull", "missing",
		"--name", buildContainerName(request.GetBuildId()),
		"--restart", "no",
		"--label", host.BuildLabel + "=" + request.GetBuildId(),
		"--memory", buildContainerMemory,
		"--cpus", buildContainerCPUs,
		"--pids-limit", buildContainerPidsLimit,
	}
	arguments = append(arguments, uidMap()...)
	arguments = append(arguments,
		"--user", fmt.Sprintf("%d:%d", buildUser, buildUser),
		"--cap-drop", "all",
		"--security-opt", "no-new-privileges",
		"--env", "BUILDKIT_HOST=unix:///run/buildkit/buildkitd.sock",
		// No login: a build without image_username or push_username pulls
		// and pushes anonymously. BuildKit creates this directory, so it
		// must be writable. The entrypoint reads this variable under set -u.
		"--env", "DOCKER_CONFIG=/home/build/.docker",
		"--volume", socketPath(root)+":/run/buildkit",
	)
	if credential, err := gitCredentialOf(request); err == nil {
		for _, file := range credential.files() {
			arguments = append(arguments, "--volume", filepath.Join(inputs, file.name)+":"+gitCredentialMount+"/"+file.name+":ro")
		}
	}
	if request.GetPushUsername() != "" {
		arguments = append(arguments, "--volume", filepath.Join(inputs, pushLoginFile)+":"+pushLoginMount+"/config.json:ro")
	}
	if request.GetImageUsername() != "" {
		arguments = append(arguments, "--volume", filepath.Join(inputs, imageLoginFile)+":"+imageLoginMount+"/config.json:ro")
	}
	for _, input := range []struct {
		subdir  string
		present bool
	}{
		{buildArgsDir, len(request.GetBuildArgs()) > 0},
		{buildSecretsDir, len(request.GetBuildSecrets()) > 0},
		{inlineDockerfileDir, request.GetDockerfileContent() != ""},
	} {
		if input.present {
			arguments = append(arguments, "--volume", filepath.Join(inputs, input.subdir)+":"+buildInputMount+"/"+input.subdir+":ro")
		}
	}
	if isLocalImage(request.GetImage()) {
		arguments = append(arguments, "--volume", buildOutputDir(root, request.GetBuildId())+":"+outputMount)
	}
	arguments = append(arguments, request.GetBuilderImage())
	if request.GetDockerfileContent() == "" {
		arguments = append(arguments, "--repository", request.GetRepositoryUrl(), "--commit", request.GetCommitSha())
	}
	arguments = append(arguments,
		"--type", request.GetSourceType(),
		"--base-directory", request.GetBaseDirectory(),
		"--dockerfile", request.GetDockerfilePath(),
		"--image", request.GetImage(),
	)
	if request.GetPushImage() != "" {
		arguments = append(arguments, "--push-image", request.GetPushImage())
	}
	if request.GetTarget() != "" {
		arguments = append(arguments, "--target", request.GetTarget())
	}
	if request.GetStaticRoot() != "" {
		arguments = append(arguments, "--static-root", request.GetStaticRoot())
	}
	for _, flag := range []struct {
		set  bool
		name string
	}{
		{request.GetUntrustedSource(), "--untrusted-source"},
		{request.GetSkipSubmodules(), "--skip-submodules"},
		{request.GetSkipLfs(), "--skip-lfs"},
		{request.GetFullHistory(), "--full-history"},
	} {
		if flag.set {
			arguments = append(arguments, flag.name)
		}
	}
	return arguments
}

// startBuild starts the build container. A repeated request for the same
// build returns the existing container instead of a second build.
func startBuild(root, podman string, request *controlv1.ImageBuildRequest) (*controlv1.ImageBuildResult, error) {
	if err := validateBuild(request); err != nil {
		return nil, err
	}
	name := buildContainerName(request.GetBuildId())
	existing, err := host.OutputWithTimeout(
		exec.Command(podman, "container", "inspect", "--format", "{{.Id}}", name),
		host.PodmanQueryTimeout,
	)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	if existing.Success {
		return &controlv1.ImageBuildResult{RuntimeId: host.TrimmedLossy(existing.Stdout), Name: name}, nil
	}
	if _, err := os.Stat(filepath.Join(socketPath(root), "buildkitd.sock")); err != nil {
		return nil, errors.New("BuildKit is not running on this Node.")
	}
	// The second check of the limit (decision 0035 of Coolify): Coolify
	// claims a slot first and puts the build back in its queue on this
	// error.
	if request.GetMaxConcurrentBuilds() > 0 {
		running, err := runningBuilds(podman)
		if err != nil {
			return nil, err
		}
		if !builderHasSlot(running, name, request.GetMaxConcurrentBuilds()) {
			return nil, errors.New(builderBusy)
		}
	}
	local := isLocalImage(request.GetImage())
	if local {
		dir := buildOutputDir(root, request.GetBuildId())
		// Only the output of this build: another build on this Node can
		// have an archive that waits for its image.load.
		_ = os.RemoveAll(dir)
		removeStaleOutputs(root, podman, time.Now())
		if os.MkdirAll(dir, 0o777) != nil {
			return nil, errors.New("The build output directory could not be created.")
		}
		if err := ownByBuildUser(dir); err != nil {
			return nil, err
		}
	}
	hasInputs, err := writeBuildInputs(root, request)
	if err != nil {
		removeBuildInputs(root, request.GetBuildId())
		return nil, err
	}
	started, err := runBuild(root, podman, request, name)
	if local && err != nil {
		_ = os.RemoveAll(buildOutputDir(root, request.GetBuildId()))
	}
	if hasInputs {
		if err == nil {
			removeBuildInputsAfterBuild(root, podman, request.GetBuildId())
		} else {
			removeBuildInputs(root, request.GetBuildId())
		}
	}
	return started, err
}

func runBuild(root, podman string, request *controlv1.ImageBuildRequest, name string) (*controlv1.ImageBuildResult, error) {
	output, err := host.OutputWithTimeout(exec.Command(podman, buildArguments(root, request)...), host.PodmanDeployTimeout)
	if err != nil {
		return nil, errors.New(host.PodmanFailure(err))
	}
	if !output.Success {
		return nil, errors.New(registry.StderrOr(output.Stderr, "Podman could not start the build."))
	}
	runtimeID := host.TrimmedLossy(output.Stdout)
	if runtimeID == "" {
		return nil, errors.New("Podman did not return a container ID.")
	}
	return &controlv1.ImageBuildResult{RuntimeId: runtimeID, Name: name}, nil
}

// removeStaleOutputs deletes the output of builds that ended more than a
// day ago and were never loaded: they failed, were cancelled, or Coolify
// did not load them. A build runs at most a few hours and Coolify loads it
// right after, so the age keeps every archive that waits for its load, also
// when several builds run on this Node.
func removeStaleOutputs(root, podman string, now time.Time) {
	entries, err := os.ReadDir(filepath.Join(root, outputDir))
	if err != nil {
		return
	}
	for _, entry := range entries {
		path := filepath.Join(root, outputDir, entry.Name())
		if !isStaleOutput(path, now) {
			continue
		}
		output, err := host.OutputWithTimeout(
			exec.Command(podman, "container", "exists", buildContainerName(entry.Name())),
			host.PodmanQueryTimeout,
		)
		if err != nil || !output.Success {
			_ = os.RemoveAll(path)
		}
	}
}

func isStaleOutput(path string, now time.Time) bool {
	info, err := os.Stat(path)
	return err == nil && !now.Before(info.ModTime()) && now.Sub(info.ModTime()) >= staleOutputAge
}

func validateLoad(request *controlv1.ImageLoadRequest) error {
	if !validID(request.GetBuildId()) {
		return errors.New("The build ID is invalid.")
	}
	if !host.ValidLocalImage(request.GetImage()) {
		return errors.New("The image must be a localhost/ image.")
	}
	if request.GetKeepTags() < 1 || request.GetKeepTags() > 100 {
		return errors.New("keep_tags must be 1 to 100.")
	}
	return nil
}

// load loads the archive of a local build, then keeps the newest keep_tags
// images of its repository.
func load(root, podman string, request *controlv1.ImageLoadRequest) (*controlv1.ImageLoadResult, error) {
	if err := validateLoad(request); err != nil {
		return nil, err
	}
	dir := buildOutputDir(root, request.GetBuildId())
	archive := filepath.Join(dir, archiveFile)
	if info, err := os.Stat(archive); err == nil && info.Mode().IsRegular() {
		output, err := host.OutputWithTimeout(exec.Command(podman, "load", "--input", archive), host.PodmanDeployTimeout)
		if err != nil {
			return nil, errors.New(host.PodmanFailure(err))
		}
		if !output.Success {
			return nil, errors.New(registry.StderrOr(output.Stderr, "Podman could not load the build."))
		}
	}
	imageID := host.ImageID(podman, request.GetImage())
	if imageID == "" {
		return nil, errors.New("The build left no image to load.")
	}
	_ = os.RemoveAll(dir)
	removeOldTags(podman, request.GetImage(), int(request.GetKeepTags()))
	return &controlv1.ImageLoadResult{Image: request.GetImage(), ImageId: imageID}, nil
}

// removeOldTags runs `podman rmi` without --force: a tag that a container
// uses stays.
func removeOldTags(podman, image string, keep int) {
	colon := strings.LastIndexByte(image, ':')
	if colon < 0 {
		return
	}
	output, err := host.OutputWithTimeout(exec.Command(podman, "images", "--format", "json"), host.PodmanQueryTimeout)
	if err != nil {
		return
	}
	var images []any
	decoder := json.NewDecoder(bytes.NewReader(output.Stdout))
	decoder.UseNumber()
	if !utf8.Valid(output.Stdout) || decoder.Decode(&images) != nil {
		return
	}
	if _, err := decoder.Token(); err != io.EOF {
		return
	}
	for _, name := range oldTags(images, image[:colon], image, keep) {
		_, _ = host.OutputWithTimeout(exec.Command(podman, "rmi", name), host.PodmanQueryTimeout)
	}
}

// oldTags are the tags of repository on every image beyond the newest keep, by
// creation time. Builds from the cache give one image many tags. They share
// its layers, so they stay together: any of them can wait for its deployment.
// The image that was just loaded is always one of the kept images.
func oldTags(images []any, repository, current string, keep int) []string {
	type tagged struct {
		created int64
		id      string
		names   []string
	}
	prefix := repository + ":"
	var found []*tagged
	byID := map[string]*tagged{}
	for _, image := range images {
		object, _ := image.(map[string]any)
		id, _ := object["Id"].(string)
		names, _ := object["Names"].([]any)
		for _, name := range names {
			name, ok := name.(string)
			if !ok || !strings.HasPrefix(name, prefix) {
				continue
			}
			// Podman lists an image once for each of its tags, each time with all names.
			if byID[id] == nil {
				byID[id] = &tagged{created: jsonInt64(object["Created"]), id: id}
				found = append(found, byID[id])
			}
			if !slices.Contains(byID[id].names, name) {
				byID[id].names = append(byID[id].names, name)
			}
		}
	}
	slices.SortStableFunc(found, func(left, right *tagged) int {
		if left.created != right.created {
			return cmp.Compare(right.created, left.created)
		}
		return strings.Compare(right.id, left.id)
	})
	var old []string
	skip := max(keep-1, 0)
	for _, image := range found {
		if slices.Contains(image.names, current) {
			continue
		}
		if skip > 0 {
			skip--
			continue
		}
		old = append(old, image.names...)
	}
	return old
}

// jsonInt64 is serde_json's as_i64 of a value decoded with UseNumber: an
// integer that fits in i64, else 0.
func jsonInt64(value any) int64 {
	number, ok := value.(json.Number)
	if !ok {
		return 0
	}
	parsed, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil {
		return 0
	}
	return parsed
}
