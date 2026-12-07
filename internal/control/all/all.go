// Package all wires the feature units of the control channel into the
// core. cmd/sentinel passes Build to control.AssignmentClient.Run.
package all

import (
	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/images"
	"github.com/coollabsio/sentinel/internal/control/ingress"
	"github.com/coollabsio/sentinel/internal/control/net"
	"github.com/coollabsio/sentinel/internal/control/transfer"
	"github.com/coollabsio/sentinel/internal/control/workload"
)

// Build creates every unit for node and fills node.Ports. The merge order
// keeps Rust's startup cleanup order: transfer leftovers (volume, image,
// database) before the builder registry and build inputs.
func Build(node *control.Node) control.Features {
	var features control.Features
	features.Merge(transfer.New(node))
	features.Merge(images.New(node))
	features.Merge(workload.New(node))
	features.Merge(net.New(node))
	features.Merge(ingress.New(node))
	return features
}
