package credentialstatus

import (
	"context"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/status"
)

type statusListTrust struct {
	service      Service
	rule         credential.IssuerRule
	policy       credential.Policy
	verification credential.Verification
	time         credential.VerificationTime
}

func (s statusListTrust) ResolveKey(ctx context.Context, locator credential.KeyLocator, claimedIssuer string) (credential.IssuerKey, error) {
	if s.rule.KeyResolution == credential.KeyResolutionDID {
		if err := s.policy.CheckDIDMethodAllowed(locator); err != nil {
			return credential.IssuerKey{}, err
		}
	}
	k, err := s.service.ResolveIssuer(ctx, s.rule, credential.ResolveRequest{
		Time: s.time, Subject: credential.KeySubjectStatusIssuer, Locator: locator, ClaimedIssuer: claimedIssuer,
	})
	if err != nil {
		return credential.IssuerKey{}, err
	}
	if !s.matchesIssuer(k.KeyResolution, k.Issuer, k.Root) {
		return credential.IssuerKey{}, fmt.Errorf("%w: %w: status list signer differs from credential issuer", credential.ErrRefused, credential.ErrBinding)
	}
	return k, nil
}

func (s statusListTrust) VerifyCredential(ctx context.Context, raw []byte, format string) (credential.ParsedCredential, credential.Verification, error) {
	f, err := s.service.Format(format)
	if err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, err
	}
	r, err := f.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, err
	}
	v, err := s.service.verifyProof(ctx, f, raw, r, s.rule, s.policy, credential.KeySubjectStatusIssuer, s.time)
	if err != nil {
		return credential.ParsedCredential{}, credential.Verification{}, err
	}
	if v.RawDigest != r.Digest() {
		return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("%w: %w", credential.ErrRefused, credential.ErrRawDigest)
	}
	if !s.matchesIssuer(v.KeyResolution, v.Issuer, v.Root) {
		return credential.ParsedCredential{}, credential.Verification{}, fmt.Errorf("%w: %w: status list signer differs from credential issuer", credential.ErrRefused, credential.ErrBinding)
	}
	return r, v, nil
}

func (s statusListTrust) matchesIssuer(mechanism credential.KeyResolution, issuer credential.IssuerID, root string) bool {
	return mechanism == s.rule.KeyResolution && issuer.Kind == s.verification.Issuer.Kind &&
		issuer.Value == s.verification.Issuer.Value && root == s.verification.Root
}

var _ status.ListTrust = statusListTrust{}
