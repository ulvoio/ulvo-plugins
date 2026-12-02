package adapter

import "fmt"

// Backend weights (protocol 0.3, feature "weights"): a weight is 1 to
// MaxWeight. 0 is read as 1, because a sender that does not know the feature
// leaves the field out; anything else is refused with the table.
const MaxWeight = 256

// BackendWeight checks one weight of a table and returns the one to use.
func BackendWeight(w int) (int, error) {
	if w == 0 {
		return 1, nil
	}
	if w < 1 || w > MaxWeight {
		return 0, fmt.Errorf("weight %d is outside 1 to %d", w, MaxWeight)
	}
	return w, nil
}

// EqualWeights reports whether every weight is the same (or there is none).
func EqualWeights(ws []int) bool {
	for _, w := range ws {
		if w != ws[0] {
			return false
		}
	}
	return true
}
