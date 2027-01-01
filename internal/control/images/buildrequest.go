package images

// The validation of image.build.v1 requests. Every value reaches Podman,
// Git or BuildKit as an argument or a file, so each field takes only the
// characters it needs.

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/control/registry"
	"github.com/coollabsio/sentinel/protocol/controlv1"
)

func validRelativePath(value string) bool {
	if len(value) > 512 || strings.HasPrefix(value, "/") || !onlyChars(value, "._-/") {
		return false
	}
	for segment := range strings.SplitSeq(value, "/") {
		if segment == ".." || strings.HasPrefix(segment, "-") {
			return false
		}
	}
	return true
}

type gitCredentialKind int

const (
	gitNone gitCredentialKind = iota
	// gitHTTPSToken: an empty username is "x-access-token".
	gitHTTPSToken
	gitSSHKey
)

// gitCredential is the Git credential of one build (decision 0011).
type gitCredential struct {
	kind     gitCredentialKind
	token    string
	username string
	key      string
	// knownHosts has lines of known_hosts. Empty: the builder does not check the host key.
	knownHosts string
}

func gitCredentialOf(request *controlv1.ImageBuildRequest) (gitCredential, error) {
	username := request.GetGitHttpsUsername()
	if username != "" {
		if request.GetGitHttpsToken() == "" {
			return gitCredential{}, errors.New("A Git HTTPS username needs a Git HTTPS token.")
		}
		if !validHTTPSUsername(username) {
			return gitCredential{}, errors.New("The Git HTTPS username must be 1 to 64 ASCII letters, digits, `.`, `_`, or `-`.")
		}
	}
	token, key := request.GetGitHttpsToken(), request.GetGitSshPrivateKey()
	knownHosts := request.GetGitSshKnownHosts()
	if knownHosts != "" && key == "" {
		return gitCredential{}, errors.New("SSH host keys need a Git SSH private key.")
	}
	if len(knownHosts) > maxKnownHostsBytes || strings.Contains(knownHosts, "\x00") {
		return gitCredential{}, errors.New("The SSH host keys must be text of at most 128 KiB.")
	}
	switch {
	case token == "" && key == "":
		return gitCredential{kind: gitNone}, nil
	case key == "" && validHTTPSToken(token):
		return gitCredential{kind: gitHTTPSToken, token: token, username: username}, nil
	case token == "" && validSSHPrivateKey(key):
		return gitCredential{kind: gitSSHKey, key: key, knownHosts: knownHosts}, nil
	case token == "":
		return gitCredential{}, errors.New("The Git SSH private key is invalid.")
	case key == "":
		return gitCredential{}, errors.New("The Git HTTPS token is invalid.")
	default:
		return gitCredential{}, errors.New("A build takes at most one Git credential.")
	}
}

type inputFile struct{ name, contents string }

// files are the file names under gitCredentialMount and their contents;
// the entrypoint picks the Git transport by the file that exists.
func (c gitCredential) files() []inputFile {
	switch c.kind {
	case gitHTTPSToken:
		files := []inputFile{{"token", c.token}}
		if c.username != "" {
			files = append(files, inputFile{"username", c.username})
		}
		return files
	case gitSSHKey:
		// OpenSSH needs the final newline and no carriage returns.
		files := []inputFile{{"ssh-key", strings.TrimSpace(strings.ReplaceAll(c.key, "\r", "")) + "\n"}}
		if c.knownHosts != "" {
			files = append(files, inputFile{"known_hosts", strings.ReplaceAll(c.knownHosts, "\r", "") + "\n"})
		}
		return files
	}
	return nil
}

// validHTTPSUsername: the helper of the entrypoint prints it after
// username=, so no character may end the line or reach the shell.
func validHTTPSUsername(value string) bool {
	return len(value) >= 1 && len(value) <= 64 && onlyChars(value, "._-")
}

func isASCIIGraphic(c byte) bool { return c >= '!' && c <= '~' }

func validHTTPSToken(value string) bool {
	if len(value) < 1 || len(value) > 1_024 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIGraphic(value[i]) {
			return false
		}
	}
	return true
}

func validSSHPrivateKey(value string) bool {
	key := strings.TrimSpace(value)
	if len(key) > 16_384 || !strings.HasPrefix(key, "-----BEGIN ") || !strings.HasSuffix(key, "PRIVATE KEY-----") {
		return false
	}
	first := rustLines(key)
	if len(first) == 0 || !strings.HasSuffix(first[0], "PRIVATE KEY-----") {
		return false
	}
	for i := 0; i < len(key); i++ {
		if c := key[i]; !isASCIIGraphic(c) && c != ' ' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

func validURLPath(value string) bool {
	return value != "" && value[0] != '-' && onlyChars(value, "-._~/%+")
}

func validSSHUser(value string) bool {
	return value != "" && len(value) <= 64 && value[0] != '-' && onlyChars(value, "-._")
}

func validSSHHost(value string) bool {
	return value != "" && len(value) <= 253 && value[0] != '-' && value[0] != '.' && onlyChars(value, "-.")
}

// validRepositoryURL: https://host/path without user info. Only these
// characters, so no newline and no - prefix reaches Git.
func validRepositoryURL(value string) bool {
	rest, ok := strings.CutPrefix(value, "https://")
	if !ok {
		return false
	}
	hostPart, _, _ := strings.Cut(rest, "/")
	return len(value) <= 2_048 && hostPart != "" && !strings.Contains(hostPart, "@") &&
		strings.Contains(rest, "/") && onlyChars(value, "-._~/:%+")
}

// validSSHRepositoryURL: ssh://[user@]host[:port]/path or the scp-like
// user@host:path.
func validSSHRepositoryURL(value string) bool {
	if len(value) > 2_048 {
		return false
	}
	if rest, ok := strings.CutPrefix(value, "ssh://"); ok {
		authority, path, ok := strings.Cut(rest, "/")
		if !ok {
			return false
		}
		hostPort := authority
		if user, after, ok := strings.Cut(authority, "@"); ok {
			if !validSSHUser(user) {
				return false
			}
			hostPort = after
		}
		hostName := hostPort
		if name, port, ok := strings.Cut(hostPort, ":"); ok {
			if number, ok := parseU16(port); !ok || number == 0 {
				return false
			}
			hostName = name
		}
		return validSSHHost(hostName) && validURLPath(path)
	}
	user, rest, ok := strings.Cut(value, "@")
	if !ok {
		return false
	}
	hostName, path, ok := strings.Cut(rest, ":")
	return ok && validSSHUser(user) && validSSHHost(hostName) && validURLPath(path)
}

// parseU16 parses like Rust's u16::from_str: ASCII digits with an
// optional leading +.
func parseU16(value string) (uint16, bool) {
	digits := strings.TrimPrefix(value, "+")
	if digits == "" || strings.ContainsFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	number, err := strconv.ParseUint(digits, 10, 16)
	return uint16(number), err == nil
}

// rustDebug formats value like Rust's {:?} of a str: quoted, with NUL, tab,
// CR, LF, backslash and double quote escaped and other unprintable
// characters as \u{hex}.
func rustDebug(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case 0:
			out.WriteString(`\0`)
		case '\t':
			out.WriteString(`\t`)
		case '\r':
			out.WriteString(`\r`)
		case '\n':
			out.WriteString(`\n`)
		case '\\':
			out.WriteString(`\\`)
		case '"':
			out.WriteString(`\"`)
		default:
			if unicode.IsPrint(r) {
				out.WriteRune(r)
			} else {
				fmt.Fprintf(&out, `\u{%x}`, r)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}

func validImageReference(value string) bool {
	return value != "" && value[0] != '-' && len(value) <= 2_048 && onlyChars(value, "._-/:@")
}

func validateBuild(request *controlv1.ImageBuildRequest) error {
	if !validID(request.GetBuildId()) {
		return errors.New("The build ID is invalid.")
	}
	if !validImageReference(request.GetBuilderImage()) {
		return errors.New("The builder image is invalid.")
	}
	if err := validateVariables(request); err != nil {
		return err
	}
	if err := validateTargetStage(request); err != nil {
		return err
	}
	if err := validateStaticRoot(request); err != nil {
		return err
	}
	if request.GetDockerfileContent() != "" {
		if err := validateInlineDockerfile(request); err != nil {
			return err
		}
	} else if err := validateGitSource(request); err != nil {
		return err
	}
	external := isExternalTag(request.GetImage())
	if !host.ValidLocalImage(request.GetImage()) && !external {
		return errors.New("The build image must be a localhost/ image or a tag in a registry.")
	}
	hasLogin, err := registry.ValidateLogin(request.GetImageUsername(), request.GetImagePassword())
	if err != nil {
		return err
	}
	if hasLogin && !external {
		return errors.New("An image login needs an image in a registry.")
	}
	return validatePush(request)
}

// isExternalTag reports whether image is a tag in a registry, not in the
// local store.
func isExternalTag(image string) bool {
	repositoryEnd := strings.LastIndexByte(image, '/') + 1
	return !strings.HasPrefix(image, "-") && len(image) <= 2_048 && onlyChars(image, "._-/:") &&
		strings.Contains(image[repositoryEnd:], ":") && !isLocalImage(image)
}

// validateInlineDockerfile: an inline Dockerfile has no repository, so no
// Git field may be set.
func validateInlineDockerfile(request *controlv1.ImageBuildRequest) error {
	content := request.GetDockerfileContent()
	if len(content) > maxInlineDockerfileBytes || strings.Contains(content, "\x00") {
		return errors.New("The Dockerfile must be text of at most 128 KiB.")
	}
	gitFields := []string{
		request.GetRepositoryUrl(), request.GetCommitSha(), request.GetBaseDirectory(),
		request.GetDockerfilePath(), request.GetGitHttpsToken(), request.GetGitHttpsUsername(),
		request.GetGitSshPrivateKey(), request.GetGitSshKnownHosts(),
	}
	if request.GetSourceType() != "dockerfile" || slices.ContainsFunc(gitFields, func(field string) bool { return field != "" }) {
		return errors.New("A build from an inline Dockerfile takes no repository.")
	}
	return nil
}

// validateTargetStage: the stage becomes a BuildKit option value, so only
// this set.
func validateTargetStage(request *controlv1.ImageBuildRequest) error {
	stage := request.GetTarget()
	if stage == "" {
		return nil
	}
	if request.GetSourceType() != "dockerfile" {
		return errors.New("A build target needs the dockerfile source type.")
	}
	if len(stage) > 128 || !isASCIIAlphanumeric(stage[0]) || !onlyChars(stage, "_.-") {
		return fmt.Errorf("The build target %s is invalid. Use at most 128 letters, digits, _, ., and -, starting with a letter or digit.", rustDebug(stage))
	}
	return nil
}

// validateStaticRoot checks the publish directory of a build that serves
// files only, with the path rules of base_directory.
func validateStaticRoot(request *controlv1.ImageBuildRequest) error {
	root := request.GetStaticRoot()
	if root == "" {
		return nil
	}
	if request.GetSourceType() != "railpack" {
		return errors.New("A static build needs the railpack source type.")
	}
	if !validRelativePath(root) {
		return fmt.Errorf("The publish directory %s is invalid. Use . or a relative path without .. or a leading -.", rustDebug(root))
	}
	return nil
}

func validBuildVariableKey(key string) bool {
	return len(key) >= 1 && len(key) <= 255 && !(key[0] >= '0' && key[0] <= '9') && onlyChars(key, "_")
}

// validateVariables: the keys become file names and BuildKit option values,
// so only this set. A build arg is a command argument inside the build
// container, so no NUL. Keys are checked in sorted order.
func validateVariables(request *controlv1.ImageBuildRequest) error {
	for _, kind := range []struct {
		variables map[string]string
		name      string
	}{
		{request.GetBuildArgs(), "build arg"},
		{request.GetBuildSecrets(), "build secret"},
	} {
		if len(kind.variables) > maxBuildVariables {
			return fmt.Errorf("A build takes at most %d of each build-time variable kind.", maxBuildVariables)
		}
		for _, key := range slices.Sorted(maps.Keys(kind.variables)) {
			value := kind.variables[key]
			if !validBuildVariableKey(key) {
				return fmt.Errorf("The %s name %s is invalid. Use letters, digits, and _, not starting with a digit.", kind.name, rustDebug(key))
			}
			if len(value) > maxBuildVariableBytes {
				return fmt.Errorf("The %s %s is larger than 64 KiB.", kind.name, key)
			}
			if kind.name == "build arg" && strings.Contains(value, "\x00") {
				return fmt.Errorf("The build arg %s contains a NUL character.", key)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(request.GetBuildArgs())) {
		if _, ok := request.GetBuildSecrets()[key]; ok {
			return fmt.Errorf("%s is both a build arg and a build secret.", key)
		}
	}
	return nil
}

func validateGitSource(request *controlv1.ImageBuildRequest) error {
	credential, err := gitCredentialOf(request)
	if err != nil {
		return err
	}
	url := request.GetRepositoryUrl()
	switch credential.kind {
	case gitNone:
		if !validRepositoryURL(url) {
			return errors.New("The repository URL must be a public https:// URL without credentials.")
		}
	case gitHTTPSToken:
		if !validRepositoryURL(url) {
			return errors.New("The repository URL must be an https:// URL without credentials.")
		}
	case gitSSHKey:
		if !validRepositoryURL(url) && !validSSHRepositoryURL(url) {
			return errors.New("The repository URL must be an https://, ssh://, or user@host:path URL without a password.")
		}
	}
	sha := request.GetCommitSha()
	if len(sha) != 40 && len(sha) != 64 || strings.ContainsFunc(sha, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) {
		return errors.New("The commit SHA is invalid.")
	}
	switch {
	case request.GetSourceType() == "dockerfile":
	case request.GetSourceType() == "railpack" && request.GetDockerfilePath() == "":
	default:
		return errors.New("The build source type is invalid.")
	}
	if !validRelativePath(request.GetBaseDirectory()) || !validRelativePath(request.GetDockerfilePath()) {
		return errors.New("A build path is invalid.")
	}
	return nil
}

// validatePush checks the optional external target
// (image.build.external_push.v1): a tag in a registry, with an optional
// login for that registry.
func validatePush(request *controlv1.ImageBuildRequest) error {
	hasLogin, err := registry.ValidateLogin(request.GetPushUsername(), request.GetPushPassword())
	if err != nil {
		return err
	}
	image := request.GetPushImage()
	if image == "" {
		if hasLogin {
			return errors.New("A push login needs a push image.")
		}
		return nil
	}
	if !isExternalTag(image) {
		return errors.New("The push image must be a tag in a registry.")
	}
	return nil
}
