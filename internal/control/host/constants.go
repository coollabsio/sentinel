package host

// Constants that one unit owns and another reads.
const (
	// LocalImagePrefix starts the name of an image that a Node built.
	LocalImagePrefix = "localhost/"
	// BuildkitImage is the pinned rootless BuildKit image.
	BuildkitImage = "docker.io/moby/buildkit:v0.34.1-rootless@sha256:f68752a5a94acfcdad2d07867b7075601a421638e17fc5f28efc1c814d0c4f89"
	// BuildLabel marks the containers of builds.
	BuildLabel = "coolify.build"
	// BuildUIDBase is host uid of container uid 0 in the builder: the
	// rootless BuildKit user and its sub-uids stay far from host users.
	BuildUIDBase uint32 = 2_000_000_000
	// BuildUIDCount is the size of the builder uid range.
	BuildUIDCount uint32 = 262_144

	// TransferPortFirst and TransferPortLast bound the ports of volume and
	// image transfers.
	TransferPortFirst uint16 = 7800
	TransferPortLast  uint16 = 7899

	// NftTable is the nftables table of the cluster firewall.
	NftTable = "coolify_cluster"

	// IngressUnit is the systemd unit of the Caddy ingress, and
	// IngressUnitFile its path under the root.
	IngressUnit     = "coolify-ingress.service"
	IngressUnitFile = "etc/systemd/system/coolify-ingress.service"
)
