// Package workload runs the workloads of a Node: the workload.deploy,
// workload.lifecycle and workload.reconcile commands, the desired workload
// set and its converger, the boot restore, and the Podman event watcher.
package workload

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"time"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/control/host"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

type unit struct {
	node   *control.Node
	set    *workloadSet
	holds  holds
	events *runtimeEvents
}

// New builds the workload unit for node. It fills node.Ports.HoldConvergence
// and node.Ports.DesiredImages.
func New(node *control.Node) control.Features {
	u := newUnit(node)
	node.Ports.HoldConvergence = u.holds.hold
	node.Ports.DesiredImages = u.set.images
	return u.features()
}

func newUnit(node *control.Node) *unit {
	return &unit{node: node, set: openWorkloadSet(node.Root), events: newRuntimeEvents()}
}

func (u *unit) features() control.Features {
	return control.Features{
		Handlers: []control.Handler{u.deployHandler(), u.lifecycleHandler(), u.reconcileHandler()},
		Services: []func(context.Context){
			u.restore,
			func(ctx context.Context) { u.events.watch(ctx, u.node.Podman, u.node.RuntimeChanged) },
			u.converge,
		},
		SystemInfo:    []func(*controlv1.SystemInfoResult){u.systemInfo},
		Workloads:     u.set,
		RuntimeEvents: u.events,
	}
}

func (u *unit) systemInfo(info *controlv1.SystemInfoResult) {
	gpus := inventory(u.node.Root)
	info.GpuCdiDevices = gpus.devices
	info.GpuCdiCheck = gpus.check
	status := u.events.status()
	info.RuntimeEvents = &status
}

func (u *unit) deployHandler() control.Handler {
	return control.Handler{
		Type:      protocol.CapabilityWorkloadDeploy,
		Journaled: true,
		Validate: func(cmd *controlv1.Command) error {
			request := cmd.GetWorkloadDeploy()
			if request == nil {
				return control.ErrWrongPayload
			}
			_, err := podmanDeployArgs(u.node.Root, request)
			return err
		},
		NamesRefusal: true,
		FailureCode:  "workload_deploy_failed",
		Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
			deployed, err := workloadDeploy(u.node.Root, u.node.Podman, cmd.GetWorkloadDeploy())
			if err != nil {
				return err
			}
			result.Payload = &controlv1.CommandResult_WorkloadDeploy{WorkloadDeploy: deployed}
			u.workloadsChanged()
			return nil
		},
	}
}

func (u *unit) lifecycleHandler() control.Handler {
	return control.Handler{
		Type:      protocol.CapabilityWorkloadLifecycle,
		Journaled: true,
		Validate: func(cmd *controlv1.Command) error {
			request := cmd.GetWorkloadLifecycle()
			if request == nil {
				return control.ErrWrongPayload
			}
			_, err := podmanLifecycleArgs(request)
			return err
		},
		NamesRefusal: true,
		FailureCode:  "workload_lifecycle_failed",
		Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
			request := cmd.GetWorkloadLifecycle()
			release := u.drainBeforeStopping(request)
			changed, err := workloadLifecycle(u.node.Root, u.node.Podman, request)
			release()
			if err != nil {
				return err
			}
			result.Payload = &controlv1.CommandResult_WorkloadLifecycle{WorkloadLifecycle: changed}
			u.workloadsChanged()
			return nil
		},
	}
}

// reconcileHandler lets workload.reconcile.v1 change the desired set. It is
// not journaled: it carries secret values, and a repeated change with the
// same generation changes nothing.
func (u *unit) reconcileHandler() control.Handler {
	return control.Handler{
		Type:     protocol.CapabilityWorkloadReconcile,
		ReadOnly: true,
		Validate: func(cmd *controlv1.Command) error {
			request := cmd.GetWorkloadReconcile()
			if request == nil {
				return control.ErrWrongPayload
			}
			return validateReconcile(u.set.root, request)
		},
		FailureCode: "workload_reconcile_failed",
		Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
			reconciled, err := u.set.apply(cmd.GetWorkloadReconcile())
			if err != nil {
				return err
			}
			result.Payload = &controlv1.CommandResult_WorkloadReconcile{WorkloadReconcile: reconciled}
			return nil
		},
	}
}

// workloadsChanged wakes the discovery publisher and the ingress renderer
// after local workloads changed.
func (u *unit) workloadsChanged() {
	u.node.Discovery.Notify()
	u.node.Ingress.Notify()
}

// listContainers lists the containers of this Node for the converger.
func (u *unit) listContainers() ([]*controlv1.ContainerObservation, error) {
	output, err := host.OutputWithTimeout(exec.Command(u.node.Podman, "ps", "--all", "--no-trunc", "--format", "json"), host.PodmanQueryTimeout)
	if err != nil {
		return nil, errors.New("Podman is unavailable or did not answer.")
	}
	if !output.Success {
		return nil, errors.New("Podman could not list containers.")
	}
	return host.ParsePodmanContainers(output.Stdout)
}

// drainBeforeStopping takes the endpoint of a container that stops or is
// removed out of service first, so ingress sends its traffic to another
// endpoint of the workload instead of a container that is going away. Call
// release after the lifecycle action.
func (u *unit) drainBeforeStopping(request *controlv1.WorkloadLifecycleRequest) (release func()) {
	action := request.GetAction()
	if action != lifecycleStop && action != lifecycleRemove || !protocol.ValidContainerName(request.GetName()) {
		return func() {}
	}
	release = func() {}
	var wait time.Duration
	if drain := u.node.Ports.DrainEndpoint; drain != nil {
		release, wait = drain(request.GetName())
	}
	u.node.Ingress.Notify()
	if wait > 0 {
		slog.Info("draining the endpoint before the container stops", "container", request.GetName(), "seconds", uint64(wait/time.Second))
		time.Sleep(wait)
	}
	return release
}
