// Package salt provides utilities for generating salts.
package salt

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const RecommendedSize = 16

var Reader = rand.Reader

// ErrZeroSize is returned by [New] when the requested size is zero.
var ErrZeroSize = errors.New("salt: size must be greater than zero")

// New returns a salt of size bytes, read from from.
// A zero size is an error, because it would result in an unsalted hash.
func New(from io.Reader, size uint32) ([]byte, error) {
	if size == 0 {
		return nil, ErrZeroSize
	}

	salt := make([]byte, size)

	if _, err := from.Read(salt); err != nil {
		return nil, fmt.Errorf("salt: %w", err)
	}

	return salt, nil
}

// ErrReader can be used to mock errors while reading salt.
type ErrReader struct{}

func (ErrReader) Read([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}
