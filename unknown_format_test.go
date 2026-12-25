package passwap

import (
	"errors"
	"testing"

	"github.com/zitadel/passwap/argon2"
	"github.com/zitadel/passwap/bcrypt"
	"github.com/zitadel/passwap/drupal7"
	"github.com/zitadel/passwap/md5plain"
	"github.com/zitadel/passwap/md5salted"
	"github.com/zitadel/passwap/pbkdf2"
	"github.com/zitadel/passwap/phpass"
	"github.com/zitadel/passwap/scrypt"
	"github.com/zitadel/passwap/sha2"
	"github.com/zitadel/passwap/verifier"
)

// A verifier must return Skip without an error for a string in a format it
// does not know, so that the Swapper can return ErrNoVerifier.
func TestSwapper_unknownFormat(t *testing.T) {
	const unknown = "$unknown$abc"

	tests := []struct {
		name     string
		verifier verifier.Verifier
	}{
		{"argon2", argon2.NewVerifier(nil)},
		{"bcrypt verifier", bcrypt.NewVerifier(nil)},
		{"bcrypt hasher", bcrypt.New(bcrypt.DefaultCost, nil)},
		{"drupal7", drupal7.NewVerifier(nil)},
		{"md5plain", md5plain.NewVerifier()},
		{"md5salted", md5salted.NewVerifier()},
		{"pbkdf2", pbkdf2.NewVerifier(nil)},
		{"phpass", phpass.NewVerifier(nil)},
		{"scrypt", scrypt.NewVerifier(nil)},
		{"sha2 verifier", sha2.NewVerifier(nil)},
		{"sha2 hasher", sha2.New512(sha2.RoundsDefault, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSwapper(testHasher, tt.verifier)

			if err := s.Validate(unknown); !errors.Is(err, ErrNoVerifier) {
				t.Errorf("Swapper.Validate() error = %v, want %v", err, ErrNoVerifier)
			}
			if _, err := s.Verify(unknown, "password"); !errors.Is(err, ErrNoVerifier) {
				t.Errorf("Swapper.Verify() error = %v, want %v", err, ErrNoVerifier)
			}
		})
	}
}
