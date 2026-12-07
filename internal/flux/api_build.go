package flux

// Image builds (decision 0006) and local image transfers between Nodes
// (decision 0030). Sentinel validates every field; these handlers only map
// the JSON from Coolify.

import (
	"context"
	"net/http"

	"github.com/coollabsio/sentinel/internal/protocol"
	v1 "github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

type imageBuildRequest struct {
	ServerID     string `json:"server_id"`
	CommandID    string `json:"command_id"`
	BuildID      string `json:"build_id"`
	BuilderImage string `json:"builder_image"`
	// Empty for an inline Dockerfile; Sentinel checks the combination.
	RepositoryURL       string            `json:"repository_url,default"`
	CommitSHA           string            `json:"commit_sha,default"`
	SourceType          string            `json:"source_type"`
	BaseDirectory       string            `json:"base_directory,default"`
	DockerfilePath      string            `json:"dockerfile_path,default"`
	Image               string            `json:"image"`
	GitHTTPSToken       string            `json:"git_https_token,default"`
	GitHTTPSUsername    string            `json:"git_https_username,default"`
	GitSSHPrivateKey    string            `json:"git_ssh_private_key,default"`
	PushImage           string            `json:"push_image,default"`
	PushUsername        string            `json:"push_username,default"`
	PushPassword        string            `json:"push_password,default"`
	BuildArgs           map[string]string `json:"build_args,default"`
	BuildSecrets        map[string]string `json:"build_secrets,default"`
	DockerfileContent   string            `json:"dockerfile_content,default"`
	Target              string            `json:"target,default"`
	StaticRoot          string            `json:"static_root,default"`
	ImageUsername       string            `json:"image_username,default"`
	ImagePassword       string            `json:"image_password,default"`
	UntrustedSource     bool              `json:"untrusted_source,default"`
	MaxConcurrentBuilds uint32            `json:"max_concurrent_builds,default"`
	SkipSubmodules      bool              `json:"skip_submodules,default"`
	SkipLFS             bool              `json:"skip_lfs,default"`
	FullHistory         bool              `json:"full_history,default"`
}

// imageBuild starts a build container. It answers when the container runs,
// not when the build ends; pulling the builder image can take minutes.
func imageBuild(ctx context.Context, a *internalAPI, header http.Header, request *imageBuildRequest) (any, error) {
	// An older Sentinel ignores these fields: it would give the Git credential
	// to the submodules of the source, or send the token as `x-access-token`.
	var needed []string
	if request.UntrustedSource {
		needed = append(needed, protocol.CapabilityImageBuildUntrustedSource)
	}
	if request.GitHTTPSUsername != "" {
		needed = append(needed, protocol.CapabilityImageBuildGitHTTPSUsername)
	}
	if len(needed) > 0 {
		if err := a.authorize(header); err != nil {
			return nil, err
		}
		if err := a.requireCapabilities(request.ServerID, needed); err != nil {
			return nil, err
		}
	}
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityImageBuild,
		&v1.Command{Payload: &v1.Command_ImageBuild{ImageBuild: &v1.ImageBuildRequest{
			BuildId:             request.BuildID,
			BuilderImage:        request.BuilderImage,
			RepositoryUrl:       request.RepositoryURL,
			CommitSha:           request.CommitSHA,
			SourceType:          request.SourceType,
			BaseDirectory:       request.BaseDirectory,
			DockerfilePath:      request.DockerfilePath,
			Image:               request.Image,
			GitHttpsToken:       request.GitHTTPSToken,
			GitHttpsUsername:    request.GitHTTPSUsername,
			GitSshPrivateKey:    request.GitSSHPrivateKey,
			PushImage:           request.PushImage,
			PushUsername:        request.PushUsername,
			PushPassword:        request.PushPassword,
			BuildArgs:           request.BuildArgs,
			BuildSecrets:        request.BuildSecrets,
			DockerfileContent:   request.DockerfileContent,
			Target:              request.Target,
			StaticRoot:          request.StaticRoot,
			ImageUsername:       request.ImageUsername,
			ImagePassword:       request.ImagePassword,
			UntrustedSource:     request.UntrustedSource,
			MaxConcurrentBuilds: request.MaxConcurrentBuilds,
			SkipSubmodules:      request.SkipSubmodules,
			SkipLfs:             request.SkipLFS,
			FullHistory:         request.FullHistory,
		}}}, deployTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetImageBuild()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"runtime_id":          value.RuntimeId,
		"name":                value.Name,
	}, nil
}

type builderReconcileRequest struct {
	ServerID          string `json:"server_id"`
	CommandID         string `json:"command_id"`
	Enabled           bool   `json:"enabled"`
	MaxUsedSpaceBytes uint64 `json:"max_used_space_bytes,default"`
	MemoryLimitBytes  uint64 `json:"memory_limit_bytes,default"`
	CPULimitMillis    uint32 `json:"cpu_limit_millis,default"`
}

func builderReconcile(ctx context.Context, a *internalAPI, header http.Header, request *builderReconcileRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityBuilderReconcile,
		&v1.Command{Payload: &v1.Command_BuilderReconcile{BuilderReconcile: &v1.BuilderReconcileRequest{
			Enabled:           request.Enabled,
			MaxUsedSpaceBytes: request.MaxUsedSpaceBytes,
			MemoryLimitBytes:  request.MemoryLimitBytes,
			CpuLimitMillis:    request.CPULimitMillis,
		}}}, deployTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetBuilderReconcile()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"enabled":             value.Enabled,
		"running":             value.Running,
		"apparmor_profile":    value.ApparmorProfile,
		"replace_pending":     value.ReplacePending,
		"memory_limit_bytes":  value.MemoryLimitBytes,
	}, nil
}

type imagePruneRequest struct {
	ServerID               string   `json:"server_id"`
	CommandID              string   `json:"command_id"`
	Keep                   []string `json:"keep,default"`
	RunningBuildContainers []string `json:"running_build_containers,default"`
}

// imagePrune removes unused images and ended build containers on one Node,
// except the keep list. A Sentinel without `image.prune.v1` gets 409.
func imagePrune(ctx context.Context, a *internalAPI, header http.Header, request *imagePruneRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityImagePrune,
		&v1.Command{Payload: &v1.Command_ImagePrune{ImagePrune: &v1.ImagePruneRequest{
			Keep:                   request.Keep,
			RunningBuildContainers: request.RunningBuildContainers,
		}}}, deployTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetImagePrune()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":           request.CommandID,
		"observed_at_unix_ms":  result.ObservedAtUnixMs,
		"freed_bytes":          value.FreedBytes,
		"removed_images":       nonNil(value.RemovedImages),
		"removed_containers":   nonNil(value.RemovedContainers),
		"kept_images":          value.KeptImages,
		"skipped":              nonNil(value.Skipped),
		"disk_available_bytes": value.DiskAvailableBytes,
	}, nil
}

type imageLoadRequest struct {
	ServerID  string `json:"server_id"`
	CommandID string `json:"command_id"`
	BuildID   string `json:"build_id"`
	Image     string `json:"image"`
	KeepTags  uint32 `json:"keep_tags"`
}

// imageLoad loads a finished local build into the Podman store of its Node.
func imageLoad(ctx context.Context, a *internalAPI, header http.Header, request *imageLoadRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityImageLoad,
		&v1.Command{Payload: &v1.Command_ImageLoad{ImageLoad: &v1.ImageLoadRequest{
			BuildId:  request.BuildID,
			Image:    request.Image,
			KeepTags: request.KeepTags,
		}}}, deployTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetImageLoad()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"image":               value.Image,
		"image_id":            value.ImageId,
	}, nil
}

type imageServeRequest struct {
	ServerID        string `json:"server_id"`
	CommandID       string `json:"command_id"`
	TransferID      string `json:"transfer_id"`
	Image           string `json:"image,default"`
	PeerIP          string `json:"peer_ip,default"`
	Secret          string `json:"secret,default"`
	ExpiresAtUnixMs int64  `json:"expires_at_unix_ms,default"`
	Stop            bool   `json:"stop,default"`
}

// imageServe exports a local image and serves it to one peer Node, repeats
// a running serve, or stops it. The export can take a few minutes for a
// large image.
func imageServe(ctx context.Context, a *internalAPI, header http.Header, request *imageServeRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityImageServe,
		&v1.Command{Payload: &v1.Command_ImageServe{ImageServe: &v1.ImageServeRequest{
			TransferId:      request.TransferID,
			Image:           request.Image,
			PeerIp:          request.PeerIP,
			Secret:          request.Secret,
			ExpiresAtUnixMs: request.ExpiresAtUnixMs,
			Stop:            request.Stop,
		}}}, deployTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetImageServe()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"address":             value.Address,
		"port":                value.Port,
		"repository":          value.Repository,
		"digest":              value.Digest,
		"image_id":            value.ImageId,
		"size_bytes":          value.SizeBytes,
		"bytes_sent":          value.BytesSent,
	}, nil
}

type imageFetchRequest struct {
	ServerID      string `json:"server_id"`
	CommandID     string `json:"command_id"`
	TransferID    string `json:"transfer_id"`
	SourceAddress string `json:"source_address"`
	SourcePort    uint32 `json:"source_port"`
	Secret        string `json:"secret"`
	Repository    string `json:"repository"`
	Digest        string `json:"digest"`
	Image         string `json:"image"`
	ImageID       string `json:"image_id"`
}

// imageFetch starts the pull of a served image on the target Node, or reads
// its state. It never waits for the pull.
func imageFetch(ctx context.Context, a *internalAPI, header http.Header, request *imageFetchRequest) (any, error) {
	result, err := a.dispatchWithTimeout(ctx, header, request.ServerID, request.CommandID, protocol.CapabilityImageFetch,
		&v1.Command{Payload: &v1.Command_ImageFetch{ImageFetch: &v1.ImageFetchRequest{
			TransferId:    request.TransferID,
			SourceAddress: request.SourceAddress,
			SourcePort:    request.SourcePort,
			Secret:        request.Secret,
			Repository:    request.Repository,
			Digest:        request.Digest,
			Image:         request.Image,
			ImageId:       request.ImageID,
		}}}, lifecycleTimeout)
	if err != nil {
		return nil, err
	}
	value := result.GetImageFetch()
	if value == nil {
		return nil, errInvalidSentinelResponse
	}
	return map[string]any{
		"command_id":          request.CommandID,
		"observed_at_unix_ms": result.ObservedAtUnixMs,
		"state":               value.State,
		"bytes_done":          value.BytesDone,
		"error":               value.Error,
		"image_id":            value.ImageId,
	}, nil
}
