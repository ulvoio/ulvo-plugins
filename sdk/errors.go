package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Code is the machine-readable error class of protocol section 3.
type Code string

// The error codes of the protocol.
const (
	CodeInvalid            Code = "invalid"
	CodeCapabilityDenied   Code = "capability_denied"
	CodeNotFound           Code = "not_found"
	CodeConflict           Code = "conflict"
	CodeNotApplicable      Code = "not_applicable"
	CodeUnsupportedVersion Code = "unsupported_version"
	CodeUnavailable        Code = "unavailable"
	CodeFailed             Code = "failed"
)

// The HTTP statuses of the protocol's error codes.
const (
	statusBadRequest      = 400
	statusForbidden       = 403
	statusNotFound        = 404
	statusConflict        = 409
	statusUnprocessable   = 422
	statusUpgradeRequired = 426
	statusInternal        = 500
	statusUnavailable     = 503
)

// status returns the HTTP status that goes with the code. An unknown code
// is a permanent failure (500).
func (c Code) status() int {
	switch c {
	case CodeInvalid:
		return statusBadRequest
	case CodeCapabilityDenied:
		return statusForbidden
	case CodeNotFound:
		return statusNotFound
	case CodeConflict:
		return statusConflict
	case CodeNotApplicable:
		return statusUnprocessable
	case CodeUnsupportedVersion:
		return statusUpgradeRequired
	case CodeUnavailable:
		return statusUnavailable
	}
	return statusInternal
}

// known reports whether c is one of the codes of the protocol.
func (c Code) known() bool {
	switch c {
	case CodeInvalid, CodeCapabilityDenied, CodeNotFound, CodeConflict,
		CodeNotApplicable, CodeUnsupportedVersion, CodeUnavailable, CodeFailed:
		return true
	}
	return false
}

// codeFromStatus is the fallback when an answer has no usable error body.
func codeFromStatus(status int) Code {
	switch status {
	case statusForbidden:
		return CodeCapabilityDenied
	case statusNotFound:
		return CodeNotFound
	case statusConflict:
		return CodeConflict
	case statusUnprocessable:
		return CodeNotApplicable
	case statusUpgradeRequired:
		return CodeUnsupportedVersion
	case statusUnavailable:
		return CodeUnavailable
	}
	if status >= 400 && status < 500 {
		return CodeInvalid
	}
	return CodeFailed
}

// maxMessage bounds the message of an error taken from the wire.
const maxMessage = 1024

// Error is the error body of protocol section 3. Plugin handlers return it to
// choose the code of their answer; Client methods return it when the core
// answers with an error. Its message must not contain secrets.
type Error struct {
	Code              Code     `json:"code"`
	Message           string   `json:"message"`
	RetryAfterSeconds int      `json:"retry_after_seconds,omitempty"`
	Supported         []string `json:"supported,omitempty"`
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Errorf returns an *Error with a formatted message.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// IsCode reports whether err is (or wraps) an *Error with the given code.
func IsCode(err error, code Code) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// decodeError turns an error answer into an *Error. A body that is not a
// valid error object is replaced by one derived from the status, and the body
// is not echoed (it may hold anything).
func decodeError(status int, body []byte) *Error {
	var e Error
	if err := json.Unmarshal(body, &e); err != nil || !e.Code.known() {
		return &Error{Code: codeFromStatus(status), Message: fmt.Sprintf("unexpected answer: HTTP %d", status)}
	}
	e.Message = truncate(e.Message, maxMessage)
	return &e
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-3]) + "..."
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
