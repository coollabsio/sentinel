package ingress

import (
	"context"

	"github.com/coollabsio/sentinel/internal/control"
	"github.com/coollabsio/sentinel/internal/protocol"
	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// New builds the ingress unit of node: the ingress.reconcile handler, the
// renderer and the certificate issuer, and the issuer's system.info fields.
// It fills node.Ports.RenderIngress and node.Ports.Ingress.
func New(node *control.Node) control.Features {
	ingress := newIngress(node.Root)
	node.Ports.Ingress = ingress
	node.Ports.RenderIngress = ingress.RenderOnce
	return control.Features{
		Handlers: []control.Handler{{
			Type:      protocol.CapabilityIngressReconcile,
			Journaled: true,
			Validate: func(cmd *controlv1.Command) error {
				request := cmd.GetIngressReconcile()
				if request == nil {
					return control.ErrWrongPayload
				}
				return validateRoutes(request)
			},
			FailureCode: "ingress_reconcile_failed",
			Run: func(_ context.Context, cmd *controlv1.Command, result *controlv1.CommandResult) error {
				reconciled, err := ingress.reconcile(cmd.GetIngressReconcile())
				if err != nil {
					return err
				}
				result.Payload = &controlv1.CommandResult_IngressReconcile{IngressReconcile: reconciled}
				node.Ingress.Notify()
				return nil
			},
		}},
		Services: []func(context.Context){
			func(ctx context.Context) { ingress.runRenderer(ctx, node.Ingress.C()) },
			func(ctx context.Context) { runIssuer(ctx, node.Root) },
		},
		SystemInfo: []func(*controlv1.SystemInfoResult){
			func(info *controlv1.SystemInfoResult) {
				info.IngressCertificates = issuerStatuses(node.Root)
				info.IngressTlsKeyId = issuerKeyID(node.Root)
			},
		},
	}
}
