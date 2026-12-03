// Package jws parses, verifies and signs compact JWS (RFC 7515) under an algorithm allow-list.
package jws

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

var (
	// ErrMalformed reports a compact JWS whose header or encoding is malformed or unsupported.
	ErrMalformed = errors.New("jws: malformed compact JWS")
	// ErrAlgorithm reports an algorithm outside the allow-list or outside Algorithms, such as "none" or a MAC algorithm.
	ErrAlgorithm = errors.New("jws: algorithm not allowed")
	// ErrKey reports a verification key that is nil, of an unsupported type or below key.MinRSABits.
	ErrKey = errors.New("jws: verification key refused")
	// ErrSignature reports a signature that is malformed, of the wrong length or does not verify.
	ErrSignature = errors.New("jws: invalid signature")
)

// Algorithms returns every algorithm Parse can accept: key's algorithms plus RS* and PS*, never "none" or HS*.
func Algorithms() []jose.SignatureAlgorithm {
	var algs []jose.SignatureAlgorithm
	for _, alg := range key.Algorithms() {
		algs = append(algs, jose.SignatureAlgorithm(alg))
	}
	return append(algs, jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512)
}

// Message is a parsed compact JWS whose signature has not been verified yet.
type Message struct {
	Header jose.Header
	sig    *jose.JSONWebSignature
	x5c    [][]byte
}

// Parse parses compact, refusing an algorithm that is not both in allowed and in Algorithms.
// It also refuses a protected "crit" or "b64" member, which would change how the payload is read.
func Parse(compact string, allowed []jose.SignatureAlgorithm) (*Message, error) {
	if strings.ContainsAny(compact, "\r\n") {
		return nil, fmt.Errorf("%w: line breaks are not allowed", ErrMalformed)
	}
	for _, segment := range strings.Split(compact, ".") {
		if _, err := base64.RawURLEncoding.Strict().DecodeString(segment); err != nil {
			return nil, fmt.Errorf("%w: base64url: %w", ErrMalformed, err)
		}
	}
	encoded, _, _ := strings.Cut(compact, ".")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	var header struct {
		Alg  jose.SignatureAlgorithm `json:"alg"`
		Crit jsontext.Value          `json:"crit"`
		B64  jsontext.Value          `json:"b64"`
		X5C  [][]byte                `json:"x5c"`
	}
	// RFC 7515 §4 requires ignoring unknown non-critical header parameters.
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	if header.Crit != nil || header.B64 != nil {
		return nil, fmt.Errorf(`%w: header: "crit" and "b64" are not supported`, ErrMalformed)
	}
	if !slices.Contains(Algorithms(), header.Alg) || !slices.Contains(allowed, header.Alg) {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithm, header.Alg)
	}
	sig, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{header.Alg})
	if err != nil {
		return nil, fmt.Errorf("%w: parse: %w", ErrMalformed, err)
	}
	return &Message{Header: sig.Signatures[0].Protected, sig: sig, x5c: header.X5C}, nil
}

// X5C returns a copy of the unverified certificate chain from the protected header.
func (s *Message) X5C() [][]byte {
	chain := slices.Clone(s.x5c)
	for i, cert := range s.x5c {
		chain[i] = bytes.Clone(cert)
	}
	return chain
}

// UnverifiedPayload returns the payload before any signature check; nothing read from it is trusted.
func (s *Message) UnverifiedPayload() []byte { return s.sig.UnsafePayloadWithoutVerification() }

// Verify checks the signature under pub (*ecdsa.PublicKey, ed25519.PublicKey or *rsa.PublicKey) and returns the payload.
func (s *Message) Verify(pub crypto.PublicKey) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return nil, fmt.Errorf("%w: ECDSA key without a curve", ErrKey)
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: Ed25519 key of %d bytes", ErrKey, len(k))
		}
	case *rsa.PublicKey:
		if err := key.ValidateRSAModulus(k); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKey, err)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported key type %T", ErrKey, pub)
	}
	payload, err := s.sig.Verify(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return payload, nil
}

// SignFunc signs message (never a digest) and returns the signature in JOSE form: r||s for ECDSA.
type SignFunc func(message []byte) ([]byte, error)

// Sign returns the compact JWS of payload under alg, one of key's algorithms, with header plus "alg".
func Sign(alg jose.SignatureAlgorithm, header map[string]any, payload []byte, sign SignFunc) (string, error) {
	if sign == nil {
		return "", errors.New("jws: signer is required")
	}
	for _, name := range []string{"alg", "crit", "b64"} {
		if _, ok := header[name]; ok {
			return "", fmt.Errorf("jws: header must not set %q", name)
		}
	}
	if _, err := sigSize(alg); err != nil {
		return "", err
	}
	protected := map[string]any{"alg": string(alg)}
	for name, value := range header {
		protected[name] = value
	}
	encoded, err := json.Marshal(protected, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("jws: encode header: %w", err)
	}
	input := base64.RawURLEncoding.EncodeToString(encoded) + "." + base64.RawURLEncoding.EncodeToString(payload)
	raw, err := sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("jws: sign: %w", err)
	}
	if _, err := P1363(alg, raw); err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}
