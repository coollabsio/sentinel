// Package all wires the feature units of the control channel into the
// core. cmd/sentinel passes Build to control.AssignmentClient.Run.
package all

import "github.com/coollabsio/sentinel/internal/control"

// Build creates every unit for node and fills node.Ports. The units of wave
// 3 (net, ingress, workload, transfer, images) are added here once they
// exist; until then the core runs alone.
func Build(node *control.Node) control.Features {
	var features control.Features
	return features
}
