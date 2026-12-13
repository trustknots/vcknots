package soft

import (
	"crypto"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/key"
)

type failingSigner struct{ err error }

func (s failingSigner) Public() crypto.PublicKey                                  { return nil }
func (s failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, s.err }

func TestSignKeepsCauseAndKeyID(t *testing.T) {
	cause := errors.New("signer unavailable")
	for _, alg := range []key.Algorithm{key.AlgorithmEdDSA, key.AlgorithmES256} {
		s := Store{keys: map[string]entry{"holder-key": {alg: alg, signer: failingSigner{cause}}}}
		_, err := s.Sign(t.Context(), "holder-key", alg, []byte("message"))
		if !errors.Is(err, cause) || !strings.Contains(err.Error(), `"holder-key"`) {
			t.Fatalf("%s: signer lost cause or key ID: %v", alg, err)
		}
	}
}
