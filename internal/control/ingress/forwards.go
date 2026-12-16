package ingress

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// A v4 server of Coolify forwards the domains of a moved resource to the
// cluster until DNS points to the ingress Nodes (decision 0041 of Coolify).
// Caddy takes the client address from X-Forwarded-For only when the request
// comes from one of these addresses.

const (
	trustedForwardsFile = "etc/coolify/network/ingress-trusted-forwards"
	maxTrustedForwards  = 256
)

func validateTrustedForwards(request *controlv1.IngressReconcileRequest) error {
	addresses := request.GetTrustedForwardIps()
	if len(addresses) > maxTrustedForwards {
		return fmt.Errorf("Ingress trusts at most %d forwarding addresses.", maxTrustedForwards)
	}
	for _, text := range addresses {
		if address, ok := parseIP(text); !ok || address.String() != text {
			return errors.New("A trusted forwarding address is not a canonical IP address.")
		}
	}
	return nil
}

// applyTrustedForwards writes the sorted addresses for the renderer, or
// removes the file when there are none.
func applyTrustedForwards(root string, request *controlv1.IngressReconcileRequest) error {
	path := filepath.Join(root, trustedForwardsFile)
	addresses := slices.Compact(slices.Sorted(slices.Values(request.GetTrustedForwardIps())))
	if len(addresses) == 0 {
		return removeTrustedForwards(root)
	}
	directory := filepath.Join(root, keyDir)
	if os.MkdirAll(directory, 0o777) != nil || os.Chmod(directory, 0o700) != nil {
		return errors.New("The ingress settings directory could not be created.")
	}
	_, err := host.WriteIfChanged(path, []byte(strings.Join(addresses, "\n")+"\n"), 0o600)
	return err
}

func removeTrustedForwards(root string) error {
	if err := os.Remove(filepath.Join(root, trustedForwardsFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("The trusted forwarding addresses could not be removed.")
	}
	return nil
}

// readTrustedForwards returns the valid addresses of the file; none when it
// is missing.
func readTrustedForwards(root string) []string {
	contents, err := os.ReadFile(filepath.Join(root, trustedForwardsFile))
	if err != nil {
		return nil
	}
	var addresses []string
	for _, line := range strings.Split(string(contents), "\n") {
		if address, ok := parseIP(strings.TrimSpace(line)); ok {
			addresses = append(addresses, address.String())
		}
	}
	return addresses
}
