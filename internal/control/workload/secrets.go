package workload

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// Workload secrets (decision 0008): values that a container reads as files
// at /run/secrets/<key>. Each value is a Podman secret of one revision, so a
// secret never changes while a container uses it. Podman reads a secret at
// each container start, so a secret of the running revision must stay until
// the container is replaced or removed.
const (
	maxSecrets          = 128
	maxSecretValueBytes = 512_000
	maxSecretID         = 1<<31 - 1
	revisionLabel       = "coolify.revision"
	// secretValueVariable is the variable of its own process that `podman
	// secret create --env` reads the value from, so the value is never in a
	// command line.
	secretValueVariable = "COOLIFY_SECRET_VALUE"
)

// secretMountArgs returns the --secret arguments of `podman run` and
// validates the secrets of the request.
func secretMountArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	secrets := request.GetSecrets()
	if len(secrets) == 0 {
		return nil, nil
	}
	if len(secrets) > maxSecrets {
		return nil, errors.New("The workload has too many secrets.")
	}
	revision, err := secretRevision(request)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]bool, len(secrets))
	var args []string
	for _, secret := range secrets {
		key := secret.GetKey()
		if !validSecretKey(key) || keys[key] {
			return nil, errors.New("A secret name is invalid.")
		}
		keys[key] = true
		value := secret.GetValue()
		if value == "" || len(value) > maxSecretValueBytes || strings.Contains(value, "\x00") {
			return nil, fmt.Errorf("The secret %s must have 1 byte to 512 kB.", key)
		}
		option := secretName(request.GetName(), revision, key) + ",type=mount,target=" + key
		for _, id := range []struct {
			field string
			value *uint32
		}{{"uid", secret.Uid}, {"gid", secret.Gid}} {
			if id.value == nil {
				continue
			}
			if *id.value > maxSecretID {
				return nil, fmt.Errorf("The %s of the secret %s is invalid.", id.field, key)
			}
			option += fmt.Sprintf(",%s=%d", id.field, *id.value)
		}
		if secret.Mode != nil {
			if *secret.Mode > 0o777 {
				return nil, fmt.Errorf("The mode of the secret %s is invalid.", key)
			}
			// Podman reads the mode as an octal number.
			option += fmt.Sprintf(",mode=%04o", *secret.Mode)
		}
		args = append(args, "--secret", option)
	}
	return args, nil
}

// createSecrets creates the missing secrets of the request. A secret of one
// revision and key always has the same value, so an existing one stays.
// Podman 4.9 cannot --replace a secret that does not exist.
func createSecrets(podman string, request *controlv1.WorkloadDeployRequest) error {
	if len(request.GetSecrets()) == 0 {
		return nil
	}
	revision, err := secretRevision(request)
	if err != nil {
		return err
	}
	for _, secret := range request.GetSecrets() {
		name := secretName(request.GetName(), revision, secret.GetKey())
		exists, err := host.OutputWithTimeout(exec.Command(podman, "secret", "exists", name), host.PodmanQueryTimeout)
		if err != nil {
			return errors.New(host.PodmanFailure(err))
		}
		switch exists.ExitCode {
		case 0:
			continue
		case 1:
		default:
			return errors.New("Podman could not check the workload secrets.")
		}
		command := exec.Command(podman, "secret", "create", "--env",
			"--label", "coolify.managed=true",
			"--label", "coolify.container="+request.GetName(),
			name, secretValueVariable)
		command.Env = append(podmanEnvironment(), secretValueVariable+"="+secret.GetValue())
		output, err := host.OutputWithTimeout(command, host.PodmanQueryTimeout)
		if err != nil {
			return errors.New(host.PodmanFailure(err))
		}
		if !output.Success {
			return fmt.Errorf("Podman could not create the secret %s.", secret.GetKey())
		}
	}
	return nil
}

// podmanEnvironment is the environment of this process that Podman may
// read: the variables of podmanRuntimeVariable without NOTIFY_SOCKET.
func podmanEnvironment() []string {
	environment := []string{}
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if podmanRuntimeVariable(name) && name != "NOTIFY_SOCKET" {
			environment = append(environment, variable)
		}
	}
	return environment
}

// deleteUnusedSecrets deletes the secrets of the container that the request
// does not use. Call it only after the container of the request runs: a
// container that still uses a deleted secret cannot start again.
func deleteUnusedSecrets(podman string, request *controlv1.WorkloadDeployRequest) error {
	keep := map[string]bool{}
	if revision, err := secretRevision(request); err == nil {
		for _, secret := range request.GetSecrets() {
			keep[secretName(request.GetName(), revision, secret.GetKey())] = true
		}
	}
	return deleteSecrets(podman, request.GetName(), keep)
}

// deleteAllSecrets deletes every secret of the container. It succeeds when
// there is none.
func deleteAllSecrets(podman, container string) error {
	return deleteSecrets(podman, container, nil)
}

func deleteSecrets(podman, container string, keep map[string]bool) error {
	// Podman 4.9 cannot filter secrets by label, so the name prefix finds them.
	listed, err := host.OutputWithTimeout(exec.Command(podman, "secret", "ls", "--format", "{{.Name}}"), host.PodmanQueryTimeout)
	if err != nil {
		return errors.New(host.PodmanFailure(err))
	}
	if !listed.Success {
		return errors.New("Podman could not list the secrets.")
	}
	prefix := secretContainerPrefix(container)
	var unused []string
	for _, line := range rustLines(host.Lossy(listed.Stdout)) {
		name := strings.TrimSpace(line)
		if strings.HasPrefix(name, prefix) && !keep[name] {
			unused = append(unused, name)
		}
	}
	if len(unused) == 0 {
		return nil
	}
	removed, err := host.OutputWithTimeout(exec.Command(podman, append([]string{"secret", "rm"}, unused...)...), host.PodmanQueryTimeout)
	if err != nil {
		return errors.New(host.PodmanFailure(err))
	}
	if !removed.Success {
		return errors.New("Podman could not delete the secrets of the workload.")
	}
	return nil
}

func secretRevision(request *controlv1.WorkloadDeployRequest) (string, error) {
	for _, label := range request.GetLabels() {
		if label.GetKey() == revisionLabel && label.GetValue() != "" {
			return label.GetValue(), nil
		}
	}
	return "", errors.New("Secrets need the coolify.revision label.")
}

// validSecretKey is a file name in /run/secrets. A `,` would end the
// --secret option.
func validSecretKey(key string) bool {
	if key == "" || len(key) > 255 || key == "." || key == ".." {
		return false
	}
	for i := 0; i < len(key); i++ {
		if c := key[i]; !isASCIIAlphanumeric(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func secretContainerPrefix(container string) string {
	return "coolify-sec-" + shortHash(container) + "-"
}

// secretName is `coolify-sec-<container>-<revision>-<key>`, each part a short
// SHA-256, so the name has no value data and stays within the Podman name
// limit.
func secretName(container, revision, key string) string {
	return secretContainerPrefix(container) + shortHash(revision) + "-" + shortHash(key)
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}
