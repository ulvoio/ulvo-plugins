package sdk

import (
	"context"
	"log/slog"
)

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyClient
	keyLogger
	keyHello
)

// HelloFrom returns the core's answer to hello: the protocol chosen, the
// granted capabilities, server.tick_seconds and server.podos_version. It is
// available in every handler (the ConfigChanged call that follows hello
// included). Its Config is the configuration at hello time; later changes
// arrive through ConfigChanged. ok is false outside a handler.
func HelloFrom(ctx context.Context) (resp HelloResponse, ok bool) {
	resp, ok = ctx.Value(keyHello).(HelloResponse)
	return resp, ok
}

// WithRequestID returns a context that carries a Podos-Request-Id. Client
// calls made with it send the id back.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyRequestID, id)
}

// RequestID returns the request id of ctx, or "".
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(keyRequestID).(string)
	return s
}

// ClientFrom returns the plugin API client of the running plugin. It is set
// in the context of every hook handler; it returns nil elsewhere.
func ClientFrom(ctx context.Context) *Client {
	c, _ := ctx.Value(keyClient).(*Client)
	return c
}

// Logger returns the plugin's logger for ctx: it writes to the plugin log
// (standard error by default) and adds the request id to every line. Never
// log configuration secrets, private keys or tokens.
func Logger(ctx context.Context) *slog.Logger {
	l, _ := ctx.Value(keyLogger).(*slog.Logger)
	if l == nil {
		return slog.Default()
	}
	return l
}
