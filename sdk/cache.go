package sdk

import "context"

// The point "cache" (round 14f): the hook cache/purge. The types are the same
// as the core's providerwire package.

const (
	// HookCachePurge is the hook of the point "cache".
	HookCachePurge = "/hook/v0/cache/purge" // POST, 30 s
	// MaxPurgeHosts is the most hosts of one PurgeRequest.
	MaxPurgeHosts = 100
)

// PurgeRequest asks the plugin to clear the provider's cache of the hosts:
// exact names, never a wildcard.
type PurgeRequest struct {
	ServerID string   `json:"server_id"`
	Hosts    []string `json:"hosts"`
}

// PurgeResponse answers every asked host once.
type PurgeResponse struct {
	Hosts []PurgeAnswer `json:"hosts"`
}

// PurgeAnswer is the state of one host: PurgePurged, PurgeSkipped or
// PurgeFailed, the reason in Error.
type PurgeAnswer struct {
	Host  string `json:"host"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// The states of PurgeAnswer.
const (
	PurgePurged  = "purged"
	PurgeSkipped = "skipped"
	PurgeFailed  = "failed"
)

// CacheProvider implements the point "cache". Purge clears the cache of the
// asked hosts by host name only and answers each of them once; it must stop
// when ctx is done and must not put secrets into errors.
type CacheProvider interface {
	Purge(ctx context.Context, r PurgeRequest) (PurgeResponse, error)
}

func (s *server) cachePurge(ctx context.Context, body []byte) (any, error) {
	var req PurgeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if len(req.Hosts) > MaxPurgeHosts {
		return nil, Errorf(CodeInvalid, "more than %d hosts", MaxPurgeHosts)
	}
	for _, h := range req.Hosts {
		if err := checkText("host", h, maxNameLen); err != nil {
			return nil, err
		}
	}
	res, err := s.p.Cache.Purge(ctx, req)
	if err != nil {
		return nil, err
	}
	if res.Hosts == nil {
		res.Hosts = []PurgeAnswer{}
	}
	for i := range res.Hosts {
		res.Hosts[i].Error = s.clip(res.Hosts[i].Error)
	}
	return res, nil
}
