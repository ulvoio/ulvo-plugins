package sdk

import "context"

// The point "storage" (round 14h): the hook storage/ensure. The types are the
// same as the core's providerwire package.

const (
	// HookStorageEnsure is the hook of the point "storage".
	HookStorageEnsure = "/hook/v0/storage/ensure" // POST, 60 s
)

// StorageRequest asks the plugin to make sure the bucket exists.
type StorageRequest struct {
	ServerID string `json:"server_id"`
	Bucket   string `json:"bucket"`
}

// StorageAnswer is the bucket and the access key's id. The secret never
// crosses this hook and the endpoint is not the plugin's to say: the core
// builds both (the security review of round 14h).
type StorageAnswer struct {
	Bucket    string `json:"bucket"`
	AccessKey string `json:"access_key"`
	Error     string `json:"error,omitempty"`
}

// StorageProvider implements the point "storage". EnsureStorage makes the
// bucket when it is absent (and never deletes or changes another) and answers
// the id of the key; it must stop when ctx is done and must not put secrets
// into errors.
type StorageProvider interface {
	EnsureStorage(ctx context.Context, r StorageRequest) (StorageAnswer, error)
}

func (s *server) storageEnsure(ctx context.Context, body []byte) (any, error) {
	var req StorageRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if err := checkText("bucket", req.Bucket, 64); err != nil {
		return nil, err
	}
	res, err := s.p.Storage.EnsureStorage(ctx, req)
	if err != nil {
		return nil, err
	}
	res.Error = s.clip(res.Error)
	return res, nil
}
