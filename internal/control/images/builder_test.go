package images

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/protocol/controlv1"
)

func dockerfileBuild(target string) *controlv1.ImageBuildRequest {
	return &controlv1.ImageBuildRequest{
		BuildId:       "b1",
		BuilderImage:  "ghcr.io/coollabsio/coolify-builder:1.0.0",
		RepositoryUrl: "https://github.com/acme/api.git",
		CommitSha:     strings.Repeat("a", 40),
		SourceType:    "dockerfile",
		Image:         "localhost/api:1",
		Target:        target,
	}
}

func hasPair(arguments []string, pair [2]string) bool {
	for i := 0; i+1 < len(arguments); i++ {
		if arguments[i] == pair[0] && arguments[i+1] == pair[1] {
			return true
		}
	}
	return false
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestLimitsBuildkitAndTheBuildContainer(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	if limit, err := buildkitMemoryLimit(0, 8*gib); err != nil || limit != 4*gib {
		t.Fatalf("default limit = %d, %v", limit, err)
	}
	if limit, err := buildkitMemoryLimit(2*gib, 8*gib); err != nil || limit != 2*gib {
		t.Fatalf("limit = %d, %v", limit, err)
	}
	if _, err := buildkitMemoryLimit(9*gib, 8*gib); err == nil {
		t.Fatal("a limit above the memory of the Node is accepted")
	}
	if _, err := buildkitMemoryLimit(1024, 8*gib); err == nil {
		t.Fatal("a limit below 256 MiB is accepted")
	}
	if cpus, err := buildkitCPUs(0, 4); err != nil || cpus != "" {
		t.Fatalf("cpus = %q, %v", cpus, err)
	}
	if cpus, err := buildkitCPUs(1500, 4); err != nil || cpus != "1.500" {
		t.Fatalf("cpus = %q, %v", cpus, err)
	}
	for _, millis := range []uint32{5000, 50} {
		if _, err := buildkitCPUs(millis, 4); err == nil {
			t.Fatalf("%d millis are accepted", millis)
		}
	}
	arguments := buildkitLimitArguments(4*gib, "1.500")
	for _, pair := range [][2]string{
		{"--memory", "4294967296"},
		{"--memory-swap", "4294967296"},
		{"--cpu-shares", "512"},
		{"--pids-limit", "4096"},
		{"--cpus", "1.500"},
	} {
		if !hasPair(arguments, pair) {
			t.Errorf("%v missing in %v", pair, arguments)
		}
	}
	if slices.Contains(buildkitLimitArguments(gib, ""), "--cpus") {
		t.Fatal("--cpus without a CPU limit")
	}
	build := buildArguments("/", dockerfileBuild(""))
	for _, pair := range [][2]string{{"--memory", "1g"}, {"--cpus", "1"}, {"--pids-limit", "1024"}} {
		if !hasPair(build, pair) {
			t.Errorf("%v missing in %v", pair, build)
		}
	}
	if !strings.Contains(buildkitdConfig(2*gib), `minFreeSpace = "10%"`) {
		t.Fatal(buildkitdConfig(2 * gib))
	}
}

func TestRefusesABuildAtTheLimit(t *testing.T) {
	running := []string{"coolify-build-a", "coolify-build-b"}
	for _, c := range []struct {
		running []string
		own     string
		max     uint32
		want    bool
	}{
		{running, "coolify-build-c", 0, true},
		{running, "coolify-build-c", 3, true},
		{running, "coolify-build-c", 2, false},
		// A retry of a running build does not count itself.
		{running, "coolify-build-b", 2, true},
		{nil, "coolify-build-a", 1, true},
	} {
		if got := builderHasSlot(c.running, c.own, c.max); got != c.want {
			t.Errorf("builderHasSlot(%v, %s, %d) = %v", c.running, c.own, c.max, got)
		}
	}
}

func TestPassesAnUntrustedSourceToTheBuilder(t *testing.T) {
	if slices.Contains(buildArguments("/", dockerfileBuild("")), "--untrusted-source") {
		t.Fatal("a trusted build passes --untrusted-source")
	}
	untrusted := dockerfileBuild("")
	untrusted.UntrustedSource = true
	if err := validateBuild(untrusted); err != nil {
		t.Fatal(err)
	}
	if arguments := buildArguments("/", untrusted); arguments[len(arguments)-1] != "--untrusted-source" {
		t.Fatalf("arguments = %v", arguments)
	}
}

func TestPassesTheGitOptionsToTheBuilder(t *testing.T) {
	flags := []string{"--skip-submodules", "--skip-lfs", "--full-history"}
	defaults := buildArguments("/", dockerfileBuild(""))
	if slices.ContainsFunc(defaults, func(argument string) bool { return slices.Contains(flags, argument) }) {
		t.Fatalf("defaults = %v", defaults)
	}
	options := dockerfileBuild("")
	options.SkipSubmodules, options.SkipLfs, options.FullHistory = true, true, true
	if got := buildArguments("/", options)[len(defaults):]; !slices.Equal(got, flags) {
		t.Fatalf("flags = %v", got)
	}
}

// knownHosts is the known_hosts file of runEntrypointGitSteps, when it is not empty.
var knownHosts string

// runEntrypointGitSteps runs the Git steps of the builder entrypoint with a
// fake git that only records its calls, except `git config`, which the real
// Git writes to a temporary home. Its checkout writes a .gitmodules, and
// the source lists one Git LFS file. It returns the log, the output, and
// the home.
func runEntrypointGitSteps(t *testing.T, credential [2]string, flags ...string) (log, output, home string) {
	t.Helper()
	home = t.TempDir()
	credentials := filepath.Join(home, "git-credential")
	must(t, os.Mkdir(credentials, 0o755))
	must(t, os.WriteFile(filepath.Join(credentials, credential[0]), []byte(credential[1]), 0o644))
	if knownHosts != "" {
		must(t, os.WriteFile(filepath.Join(credentials, "known_hosts"), []byte(knownHosts), 0o644))
	}
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	bin := filepath.Join(home, "bin")
	must(t, os.Mkdir(bin, 0o755))
	logPath := filepath.Join(home, "git.log")
	source := filepath.Join(home, "source")
	must(t, os.Mkdir(source, 0o755))
	script := "#!/bin/sh\nprintf '%s | %s\\n' \"${GIT_SSH_COMMAND:-}\" \"$*\" >> '" + logPath + "'\n" +
		"[ \"$1\" = config ] && exec '" + realGit + "' \"$@\"\n" +
		"case \"$*\" in *' checkout '*) : > '" + source + "/.gitmodules' ;; *' lfs ls-files '*) echo big.bin ;; esac\nexit 0\n"
	must(t, os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755))
	repository := "git@git.example.com:acme/api.git"
	if credential[0] == "token" {
		repository = "https://git.example.com/acme/api.git"
	}
	entrypoint, err := filepath.Abs("../../../scripts/builder-entrypoint.sh")
	must(t, err)
	arguments := append([]string{
		entrypoint,
		"--repository", repository,
		"--commit", strings.Repeat("a", 40),
		"--type", "dockerfile",
		"--image", "localhost/api:1",
	}, flags...)
	// The script stops later at the missing BuildKit, after the Git steps.
	cmd := exec.Command("sh", arguments...)
	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + bin + ":/usr/bin:/bin",
		"COOLIFY_GIT_CREDENTIALS=" + credentials,
		"COOLIFY_BUILD_SOURCE=" + source,
	}
	stdout, _ := cmd.Output()
	logged, _ := os.ReadFile(logPath)
	return string(logged), string(stdout), home
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// credentialFill is the answer of `git credential fill` in home for url.
func credentialFill(t *testing.T, home, url string) string {
	t.Helper()
	cmd := exec.Command("git", "credential", "fill")
	cmd.Env = append(os.Environ(), "HOME="+home, "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/false")
	cmd.Stdin = strings.NewReader("url=" + url + "\n\n")
	output, _ := cmd.Output()
	return string(output)
}

func tokenFor(t *testing.T, home, url string) bool {
	return strings.Contains(credentialFill(t, home, url), "password=t0ken")
}

func TestTheGitHttpsUsernameReplacesXAccessToken(t *testing.T) {
	url := "https://git.example.com/acme/api.git"
	_, _, home := runEntrypointGitSteps(t, [2]string{"token", "t0ken"})
	if answer := credentialFill(t, home, url); !strings.Contains(answer, "username=x-access-token\n") {
		t.Fatal(answer)
	}
	must(t, os.WriteFile(filepath.Join(home, "git-credential/username"), []byte("oauth2"), 0o644))
	answer := credentialFill(t, home, url)
	if !strings.Contains(answer, "username=oauth2\n") || !strings.Contains(answer, "password=t0ken\n") {
		t.Fatal(answer)
	}
}

func TestMountsAValidGitHttpsUsernameAndRejectsOthers(t *testing.T) {
	build := func(token, username string) *controlv1.ImageBuildRequest {
		request := dockerfileBuild("")
		request.GitHttpsToken, request.GitHttpsUsername = token, username
		return request
	}
	request := build("t0ken", "oauth2")
	must(t, validateBuild(request))
	arguments := buildArguments("/", request)
	for _, file := range []string{"token", "username"} {
		suffix := "/b1/" + file + ":/run/coolify-git/" + file + ":ro"
		if !slices.ContainsFunc(arguments, func(argument string) bool { return strings.HasSuffix(argument, suffix) }) {
			t.Errorf("%s is not mounted: %v", file, arguments)
		}
	}
	if slices.ContainsFunc(buildArguments("/", build("t0ken", "")), func(argument string) bool {
		return strings.Contains(argument, "/run/coolify-git/username")
	}) {
		t.Fatal("an empty username is mounted")
	}
	for _, username := range []string{"a b", "oauth2\nx", "a'b", "a$(id)", "a=b", strings.Repeat("a", 65)} {
		if got := errText(validateBuild(build("t0ken", username))); got != "The Git HTTPS username must be 1 to 64 ASCII letters, digits, `.`, `_`, or `-`." {
			t.Errorf("%q: %s", username, got)
		}
	}
	if got := errText(validateBuild(build("", "oauth2"))); got != "A Git HTTPS username needs a Git HTTPS token." {
		t.Fatal(got)
	}
}

func TestAnUntrustedSourceGetsTheTokenOnlyForItsRepository(t *testing.T) {
	parent := "https://git.example.com/acme/api.git"
	other := "https://git.example.com/acme/private.git"
	_, _, trusted := runEntrypointGitSteps(t, [2]string{"token", "t0ken"})
	if !tokenFor(t, trusted, parent) || !tokenFor(t, trusted, other) {
		t.Fatal("a trusted source does not get the token for every repository")
	}
	_, _, untrusted := runEntrypointGitSteps(t, [2]string{"token", "t0ken"}, "--untrusted-source")
	for _, url := range []string{parent, "https://git.example.com/acme/api", "https://git.example.com/acme/api.git/info/lfs"} {
		if !tokenFor(t, untrusted, url) {
			t.Errorf("no token for %s", url)
		}
	}
	for _, url := range []string{
		other,
		"https://git.example.com/acme/api-other.git",
		"https://git.example.com/acme/api.git/../private.git",
		"https://other.example.com/acme/api.git",
	} {
		if tokenFor(t, untrusted, url) {
			t.Errorf("token for %s", url)
		}
	}
}

func TestAnUntrustedSourceUsesTheSshKeyOnlyForTheCommit(t *testing.T) {
	type call struct{ fetch, key bool }
	calls := func(flags ...string) ([]call, string) {
		log, output, home := runEntrypointGitSteps(t, [2]string{"ssh-key", "key"}, flags...)
		key := "-i " + home + "/git-credential/ssh-key"
		var calls []call
		for _, line := range rustLines(log) {
			if strings.Contains(line, " fetch ") || strings.Contains(line, " lfs pull") {
				calls = append(calls, call{strings.Contains(line, " fetch "), strings.Contains(line, key)})
			}
		}
		return calls, output
	}
	if got, _ := calls(); !slices.Equal(got, []call{{true, true}, {false, true}}) {
		t.Fatalf("trusted calls = %v", got)
	}
	// The LFS objects need the key, so the builder does not pull them.
	untrusted, output := calls("--untrusted-source")
	if !slices.Equal(untrusted, []call{{true, true}}) {
		t.Fatalf("untrusted calls = %v", untrusted)
	}
	if !strings.Contains(output, "Skipping Git LFS objects (the source is not trusted") {
		t.Fatal(output)
	}
}

func TestTheRepositoryNeedsAKnownHostKey(t *testing.T) {
	key := strings.Join([]string{"-----BEGIN OPENSSH PRIVATE KEY-----", "a2V5", "-----END OPENSSH PRIVATE KEY-----"}, "\n")
	credential, err := gitCredentialOf(&controlv1.ImageBuildRequest{GitSshPrivateKey: key, GitSshKnownHosts: "git.example.com ssh-ed25519 AAAA"})
	must(t, err)
	if files := credential.files(); len(files) != 2 || files[1] != (inputFile{"known_hosts", "git.example.com ssh-ed25519 AAAA\n"}) {
		t.Fatalf("files = %v", files)
	}
	if _, err := gitCredentialOf(&controlv1.ImageBuildRequest{GitSshKnownHosts: "git.example.com ssh-ed25519 AAAA"}); err == nil {
		t.Fatal("host keys without a private key are accepted")
	}

	// The fetch of the commit, then the LFS pull, which can use another host.
	checks := func(flags ...string) []string {
		log, _, home := runEntrypointGitSteps(t, [2]string{"ssh-key", "key"}, flags...)
		var found []string
		for _, line := range rustLines(log) {
			if strings.Contains(line, " fetch ") || strings.Contains(line, " lfs pull") {
				_, check, _ := strings.Cut(line, "StrictHostKeyChecking=")
				check, _, _ = strings.Cut(check, " ")
				if strings.Contains(line, "GlobalKnownHostsFile="+home+"/git-credential/known_hosts") {
					check += " known"
				}
				found = append(found, check)
			}
		}
		return found
	}
	if got := checks(); !slices.Equal(got, []string{"no", "no"}) {
		t.Fatalf("without host keys = %v", got)
	}
	knownHosts = "git.example.com ssh-ed25519 AAAA"
	t.Cleanup(func() { knownHosts = "" })
	if got := checks(); !slices.Equal(got, []string{"yes known", "accept-new known"}) {
		t.Fatalf("with host keys = %v", got)
	}
}

func TestTheGitOptionsChangeTheGitSteps(t *testing.T) {
	gitSteps := func(flags ...string) ([]string, string) {
		log, output, _ := runEntrypointGitSteps(t, [2]string{"token", "t0ken"}, flags...)
		var calls []string
		for _, line := range rustLines(log) {
			if !strings.Contains(line, " | config ") {
				_, after, _ := strings.Cut(line, " | ")
				calls = append(calls, after)
			}
		}
		return calls, output
	}
	anyCall := func(calls []string, match func(string) bool) bool { return slices.ContainsFunc(calls, match) }
	endsWith := func(suffix string) func(string) bool {
		return func(call string) bool { return strings.HasSuffix(call, suffix) }
	}
	contains := func(part string) func(string) bool {
		return func(call string) bool { return strings.Contains(call, part) }
	}
	allow := "-c protocol.allow=never -c protocol.https.allow=always -c protocol.ssh.allow=always"
	commit := strings.Repeat("a", 40)

	calls, output := gitSteps()
	if !anyCall(calls, endsWith(allow+" fetch --quiet --depth=1 origin "+commit)) ||
		!anyCall(calls, endsWith(allow+" submodule update --quiet --init --recursive --depth=1")) ||
		!anyCall(calls, endsWith(allow+" lfs pull")) ||
		!strings.Contains(output, "(depth 1)") {
		t.Fatalf("calls = %v\noutput = %s", calls, output)
	}

	calls, output = gitSteps("--skip-submodules", "--skip-lfs", "--full-history")
	if !anyCall(calls, endsWith(allow+" fetch --quiet origin "+commit)) ||
		anyCall(calls, contains(" submodule ")) ||
		anyCall(calls, contains(" lfs pull")) ||
		!strings.Contains(output, "(full history)") ||
		!strings.Contains(output, "Skipping submodules (turned off)") ||
		!strings.Contains(output, "Skipping Git LFS objects (turned off)") {
		t.Fatalf("calls = %v\noutput = %s", calls, output)
	}

	calls, _ = gitSteps("--full-history")
	if !anyCall(calls, endsWith(allow+" submodule update --quiet --init --recursive")) {
		t.Fatalf("calls = %v", calls)
	}
}

func TestKeepsTheOutputsOfOtherBuildsForADay(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, outputDir, "waits-for-load")
	must(t, os.MkdirAll(output, 0o755))
	// false reports every build container as gone, like a build that ended
	// and waits for its image.load.
	removeStaleOutputs(root, "/bin/false", time.Now())
	if _, err := os.Stat(output); err != nil {
		t.Fatal("a fresh output was removed")
	}
	removeStaleOutputs(root, "/bin/false", time.Now().Add(staleOutputAge))
	if _, err := os.Stat(output); err == nil {
		t.Fatal("a stale output was kept")
	}
}

func TestBuildsAValidTargetStageAndRejectsOthers(t *testing.T) {
	request := dockerfileBuild("prod")
	must(t, validateBuild(request))
	if arguments := buildArguments("/", request); !slices.Equal(arguments[len(arguments)-2:], []string{"--target", "prod"}) {
		t.Fatalf("arguments = %v", arguments)
	}
	if slices.Contains(buildArguments("/", dockerfileBuild("")), "--target") {
		t.Fatal("--target without a target")
	}
	for _, stage := range []string{"a b", "-prod", "prod;x", strings.Repeat("a", 129)} {
		if validateBuild(dockerfileBuild(stage)) == nil {
			t.Errorf("%q is accepted", stage)
		}
	}
	railpack := dockerfileBuild("prod")
	railpack.SourceType = "railpack"
	if got := errText(validateBuild(railpack)); got != "A build target needs the dockerfile source type." {
		t.Fatal(got)
	}
}

func TestBuildsAValidStaticRootAndRejectsOthers(t *testing.T) {
	staticBuild := func(root string) *controlv1.ImageBuildRequest {
		request := dockerfileBuild("")
		request.SourceType, request.StaticRoot = "railpack", root
		return request
	}
	for _, root := range []string{".", "dist", "apps/web/dist"} {
		request := staticBuild(root)
		if err := validateBuild(request); err != nil {
			t.Fatalf("%s: %v", root, err)
		}
		if arguments := buildArguments("/", request); !slices.Equal(arguments[len(arguments)-2:], []string{"--static-root", root}) {
			t.Fatalf("arguments = %v", arguments)
		}
	}
	if slices.Contains(buildArguments("/", staticBuild("")), "--static-root") {
		t.Fatal("--static-root without a root")
	}
	for _, root := range []string{"/dist", "../dist", "a/../../b", "-dist", "dist;x", "a b"} {
		if validateBuild(staticBuild(root)) == nil {
			t.Errorf("%q is accepted", root)
		}
	}
	dockerfile := dockerfileBuild("")
	dockerfile.StaticRoot = "dist"
	if got := errText(validateBuild(dockerfile)); got != "A static build needs the railpack source type." {
		t.Fatal(got)
	}
}

func TestKeepsAllTagsOfTheNewestImages(t *testing.T) {
	image := func(id, created string, names ...any) any {
		return map[string]any{"Id": id, "Created": json.Number(created), "Names": names}
	}
	cached := image("new", "30", "localhost/app:a", "localhost/app:b", "localhost/app:c")
	// Podman lists an image once for each of its tags.
	images := []any{
		cached, cached, cached,
		image("middle", "20", "localhost/app:d"),
		image("old", "10", "localhost/app:e", "localhost/app:f"),
		image("other", "1", "localhost/other:a"),
	}
	for name, test := range map[string]struct {
		current string
		keep    int
		old     []string
	}{
		"the oldest image goes with all its tags":      {"localhost/app:c", 2, []string{"localhost/app:e", "localhost/app:f"}},
		"tags of the loaded image do not count":        {"localhost/app:c", 1, []string{"localhost/app:d", "localhost/app:e", "localhost/app:f"}},
		"the loaded image stays when it is the oldest": {"localhost/app:f", 2, []string{"localhost/app:d"}},
		"nothing goes below the limit":                 {"localhost/app:c", 3, nil},
	} {
		if old := oldTags(images, "localhost/app", test.current, test.keep); !slices.Equal(old, test.old) {
			t.Errorf("%s: got %v, want %v", name, old, test.old)
		}
	}
}
