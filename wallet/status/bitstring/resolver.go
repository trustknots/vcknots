// Package bitstring resolves verifiable Bitstring Status Lists with GZIP and MSB-first entries.
package bitstring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/bslentry"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/vcdm"
	"github.com/trustknots/vcknots/wallet/status"
	"github.com/trustknots/vcknots/wallet/status/internal/statuslist"
)

// Options supplies the bounded HTTP client.
type Options struct{ Client *http.Client }

// Resolver implements status.Resolver; construct it with New.
type Resolver struct {
	resolver *statuslist.Resolver
}

// BSL 1.0 §4 identifies application/vc as a credential secured with Data Integrity proofs.
var mediaFormats = map[string]string{"application/vc": "ldp_vc"}

var _ status.Resolver = (*Resolver)(nil)

// New returns a resolver using the caller's HTTP client.
func New(options Options) (*Resolver, error) {
	resolver, err := statuslist.New(statuslist.Options{Client: options.Client, Prefix: "bitstring", MediaTypes: slices.Sorted(maps.Keys(mediaFormats)), ResolveQuery: resolveQuery})
	if err != nil {
		return nil, err
	}
	return &Resolver{resolver: resolver}, nil
}

// Mechanism returns the Bitstring Status List mechanism.
func (*Resolver) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismBitstringStatusList
}

// Resolve verifies one list under each query's trust, even when the list is cached.
func (r *Resolver) Resolve(ctx context.Context, uri string, clock func() credential.VerificationTime, queries []status.Query) ([]status.Outcome, error) {
	if r == nil || r.resolver == nil {
		return nil, fmt.Errorf("%w: bitstring: use New to configure the resolver", errconfig.ErrConfig)
	}
	return r.resolver.Resolve(ctx, uri, clock, queries)
}

func resolveQuery(ctx context.Context, query status.Query, uri string, list statuslist.List, at credential.VerificationTime) (credential.StatusCheck, error) {
	ref := query.Reference
	result := credential.StatusCheck{Reference: ref, CheckedAt: at.Now}
	refuse := func(err error) (credential.StatusCheck, error) {
		return credential.StatusCheck{Reference: ref, CheckedAt: at.Now, Meaning: credential.MeaningListRefused, Message: err.Error()}, nil
	}
	if ref.URI != uri || ref.Mechanism != credential.StatusMechanismBitstringStatusList {
		return refuse(errors.New("bitstring: reference differs from list URI or mechanism"))
	}
	if err := bslentry.ValidateReference(ref); err != nil {
		return refuse(err)
	}
	parsed, _, err := query.Trust.VerifyCredential(ctx, bytes.Clone(list.Raw), mediaFormats[list.MediaType], at)
	if err != nil {
		return result, err
	}
	if !slices.Contains(parsed.Types, "BitstringStatusListCredential") {
		return refuse(errors.New("bitstring: BitstringStatusListCredential type required"))
	}
	if err := parsed.Validity.CheckAt(at.Now, at.ClockSkew); err != nil {
		return refuse(err)
	}

	subjectValue := parsed.Claims["credentialSubject"]
	if array, ok := subjectValue.([]any); ok && len(array) == 1 {
		subjectValue = array[0]
	}
	subject, ok := subjectValue.(map[string]any)
	if !ok {
		return refuse(errors.New("bitstring: one credentialSubject required"))
	}
	types, err := vcdm.Strings(subject["type"])
	if err != nil {
		return refuse(fmt.Errorf("bitstring: subject type: %w", err))
	}
	if !slices.Contains(types, "BitstringStatusList") {
		return refuse(errors.New("bitstring: BitstringStatusList subject type required"))
	}
	purposes, err := vcdm.Strings(subject["statusPurpose"])
	if err != nil {
		return refuse(fmt.Errorf("bitstring: statusPurpose: %w", err))
	}
	if !slices.Contains(purposes, ref.Purpose) {
		return refuse(errors.New("bitstring: statusPurpose mismatch"))
	}
	encoded, ok := subject["encodedList"].(string)
	if !ok {
		return refuse(errors.New("bitstring: encodedList must be a string"))
	}
	value, err := decode(encoded, ref.Size, ref.Index)
	if err != nil {
		return refuse(err)
	}
	result.Value = value
	switch {
	case ref.Purpose == "message":
		result.Meaning = credential.MeaningMessage
		result.Message = "unset"
		if value != 0 {
			result.Message = "set"
		}
		if len(ref.Messages) > 0 {
			result.Message = ref.Messages[value].Message
		}
	case value == 0:
		result.Meaning = credential.MeaningValid
	case ref.Purpose == "revocation":
		result.Meaning, result.Final = credential.MeaningRevoked, true
	case ref.Purpose == "suspension":
		result.Meaning = credential.MeaningSuspended
	case ref.Purpose == "refresh":
		result.Meaning, result.Final = credential.MeaningRefresh, true
	default:
		result.Meaning = credential.MeaningApplicationSpecific
	}
	result.ValidUntil = parsed.Validity.NotAfter
	if raw, exists := subject["ttl"]; exists {
		var millis float64
		var parseErr error
		switch n := raw.(type) {
		case json.Number:
			millis, parseErr = n.Float64()
		case float64:
			millis = n
		}
		if parseErr != nil || !(millis > 0) {
			return refuse(errors.New("bitstring: ttl must be a positive number"))
		}
		ttl := time.Duration(max(1, min(millis, float64((24*time.Hour)/time.Millisecond))) * float64(time.Millisecond))
		result.RecheckAfter = list.Fetched.Add(ttl)
	}
	result.RecheckAfter = result.RecheckDeadline(time.Time{})
	return result, nil
}
