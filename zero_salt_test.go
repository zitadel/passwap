package passwap

import (
	"testing"

	"github.com/zitadel/passwap/argon2"
	"github.com/zitadel/passwap/pbkdf2"
	"github.com/zitadel/passwap/scrypt"
)

// A Hasher must not silently create an unsalted hash when SaltLen is left out
// of its Params.
func TestHasher_zeroSaltLen(t *testing.T) {
	tests := []struct {
		name   string
		hasher Hasher
	}{
		{"argon2i", argon2.NewArgon2i(argon2.Params{Time: 1, Memory: 64, Threads: 1, KeyLen: 32}, nil)},
		{"argon2id", argon2.NewArgon2id(argon2.Params{Time: 1, Memory: 64, Threads: 1, KeyLen: 32}, nil)},
		{"pbkdf2", pbkdf2.NewSHA256(pbkdf2.Params{Rounds: 1, KeyLen: 32}, nil)},
		{"scrypt", scrypt.New(scrypt.Params{LN: 4, R: 8, P: 1, KeyLen: 32}, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if encoded, err := tt.hasher.Hash("password"); err == nil {
				t.Errorf("Hash() = %q without an error, want an error", encoded)
			}
		})
	}
}
