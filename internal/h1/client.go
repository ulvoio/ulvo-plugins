package h1

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
)

// Client makes requests over connections from Dial. Every request uses its
// own connection and sends Connection: close; a connection is never reused.
type Client struct {
	Dial func(ctx context.Context) (net.Conn, error)
}

// Response is a complete answer.
type Response struct {
	Status int
	Header Header
	Body   []byte
}

// Do sends one request and reads the whole answer, which may be at most
// maxResp bytes. hdr holds extra header fields as name, value pairs. body nil
// means none (a POST or PUT then still sends Content-Length: 0). The context
// bounds the whole call.
func (c *Client) Do(ctx context.Context, method, target string, hdr [][2]string, body []byte, maxResp int) (*Response, error) {
	if !isToken(method) || !validTarget(target) {
		return nil, malformed("bad request line")
	}
	h := Header{}
	for _, kv := range hdr {
		h[kv[0]] = append(h[kv[0]], kv[1])
	}
	lines, err := headerLines(h)
	if err != nil {
		return nil, err
	}
	var req []byte
	req = append(req, method+" "+target+" HTTP/1.1\r\nHost: plugin\r\nConnection: close\r\n"...)
	req = append(req, lines...)
	if body != nil || method == MethodPost || method == MethodPut {
		req = append(req, "Content-Length: "+strconv.Itoa(len(body))+"\r\n"...)
	}
	req = append(req, "\r\n"...)
	req = append(req, body...)

	conn, err := c.Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	resp, err := c.roundTrip(conn, method, req, maxResp)
	if err != nil {
		// The connection's deadline and the context's timer fire together;
		// either way the cause is the context.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && ctx.Err() == nil {
			return nil, context.DeadlineExceeded
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return resp, err
}

func (c *Client) roundTrip(conn net.Conn, method string, req []byte, maxResp int) (*Response, error) {
	_, werr := conn.Write(req)
	br := bufio.NewReaderSize(conn, bufSize)
	start, h, err := readHead(br)
	if err != nil {
		// The peer may answer without reading the body (a refusal): the
		// status is worth more than "broken pipe", but only when it parses.
		if werr != nil {
			return nil, werr
		}
		return nil, noEOF(err)
	}
	status, err := parseStatus(start)
	if err != nil {
		return nil, err
	}
	resp := &Response{Status: status, Header: h}
	te, hasTE := h["Transfer-Encoding"]
	_, hasCL := h["Content-Length"]
	switch {
	case hasTE:
		if len(te) != 1 || !strings.EqualFold(te[0], "chunked") || hasCL {
			return nil, malformed("unsupported Transfer-Encoding")
		}
		resp.Body, err = readChunked(br, maxResp)
	case hasCL:
		var n int
		if n, _, err = contentLength(h, maxResp); err != nil {
			break
		}
		resp.Body = make([]byte, n)
		_, err = readFull(br, resp.Body)
	case method == "HEAD" || status == 204 || status == 304:
	default:
		// No length: a cut answer would look like a whole one.
		err = malformed("answer without a length")
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// parseStatus reads "HTTP/1.1 200 OK". An interim (1xx) answer is refused.
func parseStatus(line string) (int, error) {
	if !strings.HasPrefix(line, "HTTP/1.") || len(line) < 12 || line[8] != ' ' || (len(line) > 12 && line[12] != ' ') {
		return 0, malformed("bad status line")
	}
	for i := 9; i < 12; i++ {
		if line[i] < '0' || line[i] > '9' {
			return 0, malformed("bad status line")
		}
	}
	n, _ := strconv.Atoi(line[9:12])
	if n < 200 {
		return 0, malformed("unexpected status %d", n)
	}
	return n, nil
}
