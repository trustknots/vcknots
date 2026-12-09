package jws

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"math/big"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

func sigSize(alg jose.SignatureAlgorithm) (int, error) {
	if size := key.Algorithm(alg).SignatureSize(); size > 0 {
		return size, nil
	}
	return 0, fmt.Errorf("jws: %s cannot be signed here", alg)
}

// P1363 returns a copy of a raw JOSE signature after checking its length for alg.
func P1363(alg jose.SignatureAlgorithm, sig []byte) ([]byte, error) {
	size, err := sigSize(alg)
	if err != nil {
		return nil, err
	}
	if len(sig) != size {
		return nil, fmt.Errorf("jws: %s takes %d bytes, got %d", alg, size, len(sig))
	}
	return bytes.Clone(sig), nil
}

// P1363FromDER converts an ASN.1 DER ECDSA-Sig-Value (RFC 3279) to the fixed-width r||s form of alg.
func P1363FromDER(alg jose.SignatureAlgorithm, der []byte) ([]byte, error) {
	size, err := sigSize(alg)
	if err != nil {
		return nil, err
	}
	if alg == jose.EdDSA {
		return nil, fmt.Errorf("jws: EdDSA has no DER form")
	}
	var value struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &value); err != nil {
		return nil, fmt.Errorf("jws: %s DER: %w", alg, err)
	}
	// asn1.Unmarshal ignores trailing bytes and extra SEQUENCE members; re-encoding refuses both.
	canonical, err := asn1.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("jws: %s DER: %w", alg, err)
	}
	if !bytes.Equal(canonical, der) {
		return nil, fmt.Errorf("jws: %s DER is not a canonical two-INTEGER SEQUENCE", alg)
	}
	half := size / 2
	out := make([]byte, size)
	for i, n := range []*big.Int{value.R, value.S} {
		if n.Sign() <= 0 || (n.BitLen()+7)/8 > half {
			return nil, fmt.Errorf("jws: %s DER integer out of range", alg)
		}
		n.FillBytes(out[i*half : (i+1)*half])
	}
	return out, nil
}
