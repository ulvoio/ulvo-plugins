package adapter

import (
	"bytes"
	"math"
	"strconv"
	"time"
)

// The fields every log line starts with (S9): the Meter counts from them even
// when the datagram was cut by a long URL. The scan reads "key":value pairs
// from the start of the object for as long as they are whole, and keeps the
// keys it knows; it never builds a value from a part of one.
const (
	hasID = 1 << iota
	hasStatus
	hasDuration
	hasIn
	hasOut
	hasBackend
	hasTerm // not part of hasAll: only nginx's lines lack it
	hasAll  = hasID | hasStatus | hasDuration | hasIn | hasOut | hasBackend
)

// scanned is the result of scanPrefix.
type scanned struct {
	p        Prefix
	term     []byte // HAProxy's termination state (key "f"), when in the prefix
	complete bool   // the object's closing brace was reached
}

// scanPrefix reads the prefix of the JSON object that starts at b[0]. It
// reports false for a datagram that is cut before the whole prefix (id,
// status, duration, bytes in, bytes out, backend) stands in it, or is not an
// object of flat pairs. An object that ends sooner is read as it is (fields
// it lacks are zero) when it has an id and a status. The first of a key wins.
func scanPrefix(b []byte) (s scanned, ok bool) {
	var seen int
	pos := 1
	for {
		pos = skipSpace(b, pos)
		if pos >= len(b) {
			return s, seen&hasAll == hasAll
		}
		if b[pos] == '}' {
			s.complete = true
			// A whole object that ends sooner is read as it is, but it counts
			// only with a route (or none) and a status.
			return s, seen&(hasID|hasStatus) == hasID|hasStatus
		}
		key, next, whole := scanString(b, pos)
		if !whole {
			return s, seen&hasAll == hasAll
		}
		pos = skipSpace(b, next)
		if pos >= len(b) {
			return s, seen&hasAll == hasAll
		}
		if b[pos] != ':' {
			return s, false
		}
		pos = skipSpace(b, pos+1)
		if pos >= len(b) {
			return s, seen&hasAll == hasAll
		}
		var val []byte
		switch b[pos] {
		case '"':
			v, n, w := scanString(b, pos)
			if !w {
				return s, seen&hasAll == hasAll
			}
			val, pos = v, n
		case '{', '[':
			return s, false
		default:
			end := pos
			for end < len(b) && b[end] != ',' && b[end] != '}' {
				end++
			}
			if end >= len(b) {
				return s, seen&hasAll == hasAll // a number may be cut: not whole
			}
			val, pos = bytes.TrimSpace(b[pos:end]), end
		}
		// The first of a key wins: a key that stands later (a string of the
		// URL that was not cut, say) must not override the prefix.
		var bit int
		switch string(key) {
		case "id":
			bit = hasID
		case "s":
			bit = hasStatus
		case "d":
			bit = hasDuration
		case "i":
			bit = hasIn
		case "o":
			bit = hasOut
		case "b":
			bit = hasBackend
		case "f":
			bit = hasTerm
		}
		if bit != 0 && seen&bit == 0 {
			seen |= bit
			switch bit {
			case hasID:
				s.p.ID = string(val)
			case hasStatus:
				s.p.Status = int(parseInt(val))
			case hasDuration:
				s.p.Duration = parseSeconds(val)
			case hasIn:
				s.p.BytesIn = parseInt(val)
			case hasOut:
				s.p.BytesOut = parseInt(val)
			case hasBackend:
				s.p.Backend = lastBackend(val)
			case hasTerm:
				s.term = val
			}
		}
		pos = skipSpace(b, pos)
		if pos < len(b) && b[pos] == ',' {
			pos++
		}
	}
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// scanString reads the string whose opening quote is b[i]: its raw bytes
// (escapes are not decoded), the index after the closing quote, and whether
// the closing quote is there.
func scanString(b []byte, i int) (raw []byte, next int, whole bool) {
	if i >= len(b) || b[i] != '"' {
		return nil, i, false
	}
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return b[i+1 : j], j + 1, true
		}
	}
	return nil, len(b), false
}

// parseInt reads an integer; a float is cut at its point; anything else is 0.
func parseInt(v []byte) int64 {
	if i := bytes.IndexAny(v, ".eE"); i >= 0 {
		v = v[:i]
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// parseSeconds reads a duration in seconds; a negative or unreadable one is 0,
// a huge one is capped at a day.
func parseSeconds(v []byte) time.Duration {
	f, err := strconv.ParseFloat(string(v), 64)
	if err != nil || math.IsNaN(f) || f < 0 {
		return 0
	}
	return time.Duration(min(f, 86400) * float64(time.Second))
}

// lastBackend is the address of the replica that answered. nginx lists every
// upstream it tried, separated by ", " (servers of one group) and " : " (after
// an internal redirect, such as a retry through error_page); the last one
// answered. For an answer nginx makes itself it prints an EMPTY string (not
// "-"; "-" is only for an unset variable in some paths), HAProxy prints "-:-"
// when no server was chosen. All of them mean no replica.
func lastBackend(v []byte) string {
	if j := bytes.LastIndex(v, []byte(", ")); j >= 0 {
		v = v[j+2:]
	}
	if j := bytes.LastIndex(v, []byte(" : ")); j >= 0 {
		v = v[j+3:]
	}
	if len(v) == 0 || string(v) == "-" || string(v) == "-:-" {
		return ""
	}
	return string(v)
}
