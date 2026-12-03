package sdktest

import (
	"context"
	"sync"

	"github.com/podos-org/podos-plugins/sdk"
)

// FakeEdge is an sdk.EdgeProvider that answers from a map, for a test that
// runs a provider beside a real proxy plugin or beside the core under test
// (protocol 0.4). A host that the map does not name is answered "edge" with
// the detail "fake". It records every request.
type FakeEdge struct {
	mu       sync.Mutex
	answers  map[string]sdk.EdgeAnswer
	requests []sdk.EdgeRequest
}

// NewFakeEdge returns a FakeEdge; answers is by host name (the Host field of
// an answer is set to the key).
func NewFakeEdge(answers map[string]sdk.EdgeAnswer) *FakeEdge {
	return &FakeEdge{answers: answers}
}

// ConvergeEdge implements sdk.EdgeProvider.
func (f *FakeEdge) ConvergeEdge(_ context.Context, r sdk.EdgeRequest) (sdk.EdgeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r)
	out := sdk.EdgeResponse{Hosts: []sdk.EdgeAnswer{}}
	for _, h := range r.Hosts {
		a, ok := f.answers[h.Host]
		if !ok {
			a = sdk.EdgeAnswer{Kind: sdk.EdgeKindEdge, Detail: "fake"}
		}
		a.Host = h.Host
		out.Hosts = append(out.Hosts, a)
	}
	return out, nil
}

// SetAnswers replaces the map.
func (f *FakeEdge) SetAnswers(answers map[string]sdk.EdgeAnswer) {
	f.mu.Lock()
	f.answers = answers
	f.mu.Unlock()
}

// Requests returns the requests received so far.
func (f *FakeEdge) Requests() []sdk.EdgeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sdk.EdgeRequest(nil), f.requests...)
}

// Plugin returns a provider plugin that serves f on the point "edge" and the
// three actions of a provider: connect (ends with set {"tunnel_id": "fake"}),
// status and disconnect.
func (f *FakeEdge) Plugin(name, version string) sdk.Plugin {
	say := func(text string) sdk.Action {
		return func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error { return out.Line(text) }
	}
	return sdk.Plugin{
		Name: name, Version: version, Edge: f,
		Actions: map[string]sdk.Action{
			"connect": func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
				_ = out.Line("connected")
				return sdk.SetResult(out, map[string]string{"tunnel_id": "fake"})
			},
			"status":     say("fake provider"),
			"disconnect": say("gone"),
		},
	}
}
