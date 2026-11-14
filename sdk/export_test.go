package sdk

import "context"

// Test-only access to what the SDK keeps private.
var (
	NewClient   = newClient
	CoreClient  = coreClient
	ValidKey    = validKey
	DecodeError = decodeError
)

func (c *Client) Hello(ctx context.Context, req HelloRequest) (HelloResponse, error) {
	return c.hello(ctx, req)
}

func (c Code) HTTPStatus() int { return c.status() }

func (c Code) Known() bool { return c.known() }
