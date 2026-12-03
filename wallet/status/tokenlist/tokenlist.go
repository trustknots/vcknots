// Package tokenlist resolves signed Token Status Lists with ZLIB and LSB-first entries.
package tokenlist

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/jws"
	"github.com/trustknots/vcknots/wallet/internal/numericdate"
	"github.com/trustknots/vcknots/wallet/status"
	"github.com/trustknots/vcknots/wallet/status/internal/statuslist"
)

const maxInflatedBytes = 1 << 20

// Options supplies the bounded HTTP client.
type Options struct {
	Client *http.Client
}

// Resolver implements status.Resolver; construct it with New.
type Resolver struct {
	resolver *statuslist.Resolver
}

var _ status.Resolver = (*Resolver)(nil)

// New returns a Resolver using the caller's HTTP client.
func New(o Options) (*Resolver, error) {
	resolver, err := statuslist.New(statuslist.Options{Client: o.Client, Prefix: "tokenlist", MediaTypes: []string{"application/statuslist+jwt"}, ResolveQuery: resolveQuery})
	if err != nil {
		return nil, err
	}
	return &Resolver{resolver: resolver}, nil
}

// Mechanism returns the Token Status List mechanism.
func (*Resolver) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismTokenStatusList
}

// Resolve uses one fetched or cached list for the queries in order and verifies it
// under each query's trust, including on a cache hit.
func (r *Resolver) Resolve(ctx context.Context, uri string, at credential.VerificationTime, queries []status.Query) ([]status.Outcome, error) {
	if r == nil || r.resolver == nil {
		return nil, fmt.Errorf("%w: tokenlist: use New to configure the resolver", errconfig.ErrConfig)
	}
	return r.resolver.Resolve(ctx, uri, at, queries)
}

func resolveQuery(ctx context.Context, query status.Query, uri string, list statuslist.List, at credential.VerificationTime) (credential.StatusCheck, error) {
	ref := query.Reference
	result := credential.StatusCheck{Reference: ref, CheckedAt: at.Now}
	refuse := func(err error) (credential.StatusCheck, error) {
		result.Meaning, result.Message = credential.MeaningListRefused, err.Error()
		return result, nil
	}
	if ref.URI != uri || ref.Mechanism != credential.StatusMechanismTokenStatusList || ref.Index < 0 || int64(ref.Index) > 1<<53-1 {
		return refuse(errors.New("tokenlist: invalid reference"))
	}
	payload, err := verify(ctx, strings.TrimSpace(string(list.Raw)), query.Trust)
	if err != nil {
		return result, err
	}
	claims, err := parseClaims(payload, ref.URI, at)
	if err != nil {
		return refuse(err)
	}
	value, err := readValue(claims.StatusList.Bits, claims.StatusList.List, ref.Index)
	if err != nil {
		return refuse(err)
	}
	result.Value, result.Meaning = int(value), meaning(value)
	result.ValidUntil = claims.expires
	if claims.ttl > 0 {
		result.RecheckAfter = list.Fetched.Add(claims.ttl)
	}
	if !claims.expires.IsZero() && claims.expires.Before(result.RecheckAfter) {
		result.RecheckAfter = claims.expires
	}
	return result, nil
}

func verify(ctx context.Context, raw string, trust status.ListTrust) ([]byte, error) {
	message, err := jws.Parse(raw, jws.Algorithms())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", credential.ErrRefused, err)
	}
	if message.Header.ExtraHeaders[jose.HeaderType] != "statuslist+jwt" {
		return nil, fmt.Errorf("%w: tokenlist: typ must be statuslist+jwt", credential.ErrRefused)
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	// Other JWT claims and non-critical JOSE headers are permitted by TSL §5.1.
	if err := json.Unmarshal(message.UnverifiedPayload(), &claims); err != nil {
		return nil, fmt.Errorf("%w: tokenlist: claims: %w", credential.ErrRefused, err)
	}
	keys, err := trust.ResolveKey(ctx, credential.KeyLocator{KeyID: message.Header.KeyID, X5C: message.X5C()}, claims.Issuer)
	if err != nil {
		return nil, err
	}
	if len(keys.Candidates) == 0 {
		return nil, fmt.Errorf("%w: tokenlist: no candidate keys", credential.ErrRefused)
	}
	var failures []error
	for _, candidate := range keys.Candidates {
		pub, err := candidate.CryptoKey()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		payload, err := message.Verify(pub)
		if err == nil {
			return payload, nil
		}
		failures = append(failures, err)
	}
	return nil, fmt.Errorf("%w: tokenlist: no candidate verifies: %w", credential.ErrRefused, errors.Join(failures...))
}

type tokenClaims struct {
	Subject    string         `json:"sub"`
	IssuedAt   jsontext.Value `json:"iat"`
	ExpiresAt  jsontext.Value `json:"exp"`
	NotBefore  jsontext.Value `json:"nbf"`
	TTL        jsontext.Value `json:"ttl"`
	StatusList struct {
		Bits int    `json:"bits"`
		List string `json:"lst"`
	} `json:"status_list"`
	expires time.Time
	ttl     time.Duration
}

func parseClaims(payload []byte, uri string, at credential.VerificationTime) (tokenClaims, error) {
	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, fmt.Errorf("tokenlist: claims: %w", err)
	}
	if claims.Subject != uri {
		return claims, errors.New("tokenlist: sub differs from uri")
	}
	for _, date := range []struct {
		name string
		raw  jsontext.Value
	}{{"iat", claims.IssuedAt}, {"exp", claims.ExpiresAt}, {"nbf", claims.NotBefore}} {
		if date.raw == nil && date.name != "iat" {
			continue
		}
		parsed, err := numericdate.Parse(date.raw)
		if err != nil {
			return claims, fmt.Errorf("tokenlist: %s: %w", date.name, err)
		}
		if err := numericdate.Verify(parsed, date.name, at.Now, at.ClockSkew); err != nil {
			return claims, err
		}
		if date.name == "exp" {
			seconds := new(big.Int).Quo(parsed.Num(), parsed.Denom())
			if !seconds.IsInt64() || seconds.Int64() > time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix() {
				return claims, errors.New("tokenlist: exp outside supported time range")
			}
			fraction := new(big.Rat).Sub(parsed, new(big.Rat).SetInt(seconds))
			fraction.Mul(fraction, big.NewRat(int64(time.Second), 1))
			nanos := new(big.Int).Quo(fraction.Num(), fraction.Denom())
			claims.expires = time.Unix(seconds.Int64(), nanos.Int64())
		}
	}
	if claims.TTL != nil {
		var seconds float64
		if err := json.Unmarshal(claims.TTL, &seconds); err != nil {
			return claims, fmt.Errorf("tokenlist: ttl: %w", err)
		}
		if seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
			return claims, errors.New("tokenlist: ttl must be positive")
		}
		claims.ttl = time.Duration(max(1, min(seconds, (24*time.Hour).Seconds())) * float64(time.Second))
	}
	return claims, nil
}

func readValue(bits int, encoded string, index int) (uint8, error) {
	if bits != 1 && bits != 2 && bits != 4 && bits != 8 {
		return 0, errors.New("tokenlist: bits must be 1, 2, 4 or 8")
	}
	if strings.ContainsAny(encoded, "\r\n") {
		return 0, errors.New("tokenlist: lst contains line breaks")
	}
	compressed, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return 0, fmt.Errorf("tokenlist: base64url: %w", err)
	}
	reader, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return 0, fmt.Errorf("tokenlist: zlib: %w", err)
	}
	defer reader.Close() //nolint:errcheck // The in-memory reader reports decompression errors during ReadAll.
	list, err := io.ReadAll(io.LimitReader(reader, maxInflatedBytes+1))
	if err != nil {
		return 0, fmt.Errorf("tokenlist: inflate: %w", err)
	}
	if len(list) > maxInflatedBytes {
		return 0, errors.New("tokenlist: inflated list exceeds 1 MiB")
	}
	perByte := 8 / bits
	if index/perByte >= len(list) {
		return 0, errors.New("tokenlist: index out of range")
	}
	shift := (index % perByte) * bits
	return (list[index/perByte] >> shift) & uint8(1<<bits-1), nil
}

func meaning(value uint8) credential.Meaning {
	switch value {
	case 0:
		return credential.MeaningValid
	case 1:
		return credential.MeaningRevoked
	case 2:
		return credential.MeaningSuspended
	case 3, 12, 13, 14, 15:
		return credential.MeaningApplicationSpecific
	default:
		return credential.MeaningUnknown
	}
}
