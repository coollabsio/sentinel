// Package images is the build and container-access unit of the control
// channel: image builds and the BuildKit builder, image loads and prunes,
// container logs, and exec and terminal sessions in workload containers.
package images

import (
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/registry"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// New builds the unit for node. image.prune keeps the images of
// node.Ports.DesiredImages when that port is set.
func New(node *control.Node) control.Features {
	execs := newExecs()
	terminals := newTerminals()
	return control.Features{
		Handlers: []control.Handler{
			{
				Type:        protocol.CapabilityContainerLogs,
				ReadOnly:    true,
				Validate:    check((*controlv1.Command).GetContainerLogs, validateLogs),
				FailureCode: "container_logs_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					logs, err := readLogs(node.Podman, cmd.GetContainerLogs())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_ContainerLogs{ContainerLogs: logs}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityImageBuild,
				Journaled:   true,
				Validate:    check((*controlv1.Command).GetImageBuild, validateBuild),
				FailureCode: "image_build_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					build, err := startBuild(node.Root, node.Podman, cmd.GetImageBuild())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_ImageBuild{ImageBuild: build}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityBuilderReconcile,
				Journaled:   true,
				Validate:    check((*controlv1.Command).GetBuilderReconcile, nil),
				FailureCode: "builder_reconcile_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					builder, err := reconcileBuilder(node.Root, node.Podman, cmd.GetBuilderReconcile())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_BuilderReconcile{BuilderReconcile: builder}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityImageLoad,
				Journaled:   true,
				Validate:    check((*controlv1.Command).GetImageLoad, validateLoad),
				FailureCode: "image_load_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					loaded, err := load(node.Root, node.Podman, cmd.GetImageLoad())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_ImageLoad{ImageLoad: loaded}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityImagePrune,
				Journaled:   true,
				Validate:    check((*controlv1.Command).GetImagePrune, validatePrune),
				FailureCode: "image_prune_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					request := proto.Clone(cmd.GetImagePrune()).(*controlv1.ImagePruneRequest)
					// The images of the desired set stay (decision 0026 of Coolify).
					if desired := node.Ports.DesiredImages; desired != nil {
						request.Keep = append(request.Keep, desired()...)
						slices.Sort(request.Keep)
						request.Keep = slices.Compact(request.Keep)
					}
					pruned, err := prune(node.Podman, request)
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_ImagePrune{ImagePrune: pruned}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityWorkloadExec,
				Validate:    check((*controlv1.Command).GetWorkloadExec, validateExec),
				FailureCode: "workload_exec_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					state, err := execs.exec(node.Podman, cmd.GetWorkloadExec())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_WorkloadExec{WorkloadExec: state}
					return nil
				},
			},
			{
				Type:        protocol.CapabilityWorkloadTerminal,
				Validate:    check((*controlv1.Command).GetWorkloadTerminal, validateTerminal),
				FailureCode: "workload_terminal_failed",
				Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
					opened, err := terminals.open(node.Podman, cmd.GetWorkloadTerminal())
					if err != nil {
						return err
					}
					result.Payload = &controlv1.CommandResult_WorkloadTerminal{WorkloadTerminal: opened}
					return nil
				},
			},
		},
		Cleanup: []func(){
			func() { registry.RemoveBuiltinRegistry(node.Root, node.Podman) },
			func() { removeBuildInputsAfterBuilds(node.Root, node.Podman) },
		},
		Services: []func(ctx context.Context){terminals.watchOrphans},
		Terminal: terminals,
	}
}

// check is a Validate for the payload that get returns: ErrWrongPayload
// without one, else the error of validate (nil checks nothing more).
func check[T any](get func(*controlv1.Command) *T, validate func(*T) error) func(*controlv1.Command) error {
	return func(cmd *controlv1.Command) error {
		request := get(cmd)
		if request == nil {
			return control.ErrWrongPayload
		}
		if validate == nil {
			return nil
		}
		return validate(request)
	}
}
