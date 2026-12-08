package oid4vci

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci/internal/wire"
)

func flowIssuance(t *testing.T, state issuance.State) *issuance.Issuance {
	t.Helper()
	if state == 0 {
		return nil
	}
	i, err := issuance.Begin("flow-test", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	switch state {
	case issuance.StateDeferred:
		if err := i.Defer(time.Unix(100, 0), time.Second); err != nil {
			t.Fatal(err)
		}
	case issuance.StateCompleted:
		r := i.Record()
		r.State = state
		digest, err := r.Policy.Digest()
		if err != nil {
			t.Fatal(err)
		}
		r.Issued = []issuance.IssuedCredential{{ID: "stored", PolicyDigest: digest}}
		i, err = issuance.Restore(r)
		if err != nil {
			t.Fatal(err)
		}
	case issuance.StateFailed:
		if _, _, err := i.Fail(errors.New("refused")); err != nil {
			t.Fatal(err)
		}
	}
	return i
}

func TestFlowTransitions(t *testing.T) {
	type pair struct {
		s  stage
		is issuance.State
		st step
	}
	allowed := map[pair]bool{
		{offered, 0, authorizationURL}:                                  true,
		{offered, issuance.StateStarted, authorizationURL}:              true,
		{offered, issuance.StateDeferred, authorizationURL}:             true,
		{offered, 0, tokenRequest}:                                      true,
		{offered, issuance.StateStarted, tokenRequest}:                  true,
		{offered, issuance.StateDeferred, tokenRequest}:                 true,
		{authorizing, 0, authorizationURL}:                              true,
		{authorizing, issuance.StateStarted, authorizationURL}:          true,
		{authorizing, issuance.StateDeferred, authorizationURL}:         true,
		{authorizing, 0, authorizationResponse}:                         true,
		{authorizing, issuance.StateStarted, authorizationResponse}:     true,
		{authorizing, issuance.StateDeferred, authorizationResponse}:    true,
		{authorized, 0, credentialRequestStep}:                          true,
		{authorized, issuance.StateStarted, credentialRequestStep}:      true,
		{authorized, issuance.StateDeferred, deferredCredentialRequest}: true,
	}
	for _, grant := range []string{authorizationCode, preAuthorizedCode} {
		for _, s := range []stage{offered, authorizing, authorized, outcomeUnknown, ended} {
			for _, is := range []issuance.State{0, issuance.StateStarted, issuance.StateDeferred, issuance.StateCompleted, issuance.StateFailed} {
				for _, st := range []step{authorizationURL, authorizationResponse, tokenRequest, credentialRequestStep, deferredCredentialRequest} {
					t.Run(fmt.Sprintf("grant=%s/stage=%d/issuance=%d/step=%d", grant, s, is, st), func(t *testing.T) {
						f := &Flow{stage: s, issuance: flowIssuance(t, is), view: OfferView{Grant: grant}, grants: map[string]offerGrant{authorizationCode: {}, preAuthorizedCode: {}}}
						var before issuance.Record
						if f.issuance != nil {
							before = f.issuance.Record()
						}
						var err error
						switch st {
						case authorizationURL:
							_, err = f.BeginAuthorization(context.Background())
						case authorizationResponse:
							err = f.ReceiveAuthorizationResponse(context.Background(), "https://wallet.example/callback")
						case tokenRequest:
							err = f.RequestToken(context.Background(), "")
						case credentialRequestStep:
							err = f.RequestCredentials(context.Background())
						case deferredCredentialRequest:
							err = f.RequestDeferredCredential(context.Background())
						}
						isAllowed := allowed[pair{s, is, st}] && (st != tokenRequest || grant == preAuthorizedCode) && (st != authorizationURL && st != authorizationResponse || grant == authorizationCode)
						want := ErrState
						if isAllowed {
							want = errors.ErrUnsupported
							if st == tokenRequest || st == credentialRequestStep || st == deferredCredentialRequest || st == authorizationURL || st == authorizationResponse {
								want = wallet.ErrConfig
							}
						}
						if !errors.Is(err, want) || errors.Is(err, ErrState) == isAllowed {
							t.Fatalf("want %v, got %v", want, err)
						}
						if f.stage != s || f.issuance != nil && !reflect.DeepEqual(before, f.issuance.Record()) {
							t.Fatal("refused or unsupported step changed the Flow or Issuance")
						}
						f.Offer()
						at := f.NextAttemptAt()
						if is == issuance.StateDeferred && !at.Equal(time.Unix(101, 0)) || is != issuance.StateDeferred && !at.IsZero() {
							t.Fatalf("NextAttemptAt: %v", at)
						}
					})
				}
			}
		}
	}
}

func TestFlowRequiresOfferedGrant(t *testing.T) {
	for _, grant := range []string{authorizationCode, preAuthorizedCode} {
		f := &Flow{stage: offered, view: OfferView{Grant: grant}, grants: map[string]offerGrant{grant: {}}}
		_, authErr := f.BeginAuthorization(context.Background())
		tokenErr := f.RequestToken(context.Background(), "")
		if errors.Is(authErr, wallet.ErrConfig) != (grant == authorizationCode) || errors.Is(tokenErr, wallet.ErrConfig) != (grant == preAuthorizedCode) {
			t.Fatalf("grant %s: auth=%v token=%v", grant, authErr, tokenErr)
		}
	}
}

func TestAuthorizationResponseBoundStateAndIssuer(t *testing.T) {
	expected := wire.AuthorizationExpectation{State: "random-state", Issuer: "https://as.example", RequireIssuer: true}
	for _, tc := range []struct {
		name, state, issuer string
		valid               bool
	}{
		{"bound", "random-state", "https://as.example", true},
		{"other state", "other", "https://as.example", false},
		{"missing state", "", "https://as.example", false},
		{"other issuer", "random-state", "https://other.example", false},
		{"missing issuer", "random-state", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{"state": {tc.state}, "iss": {tc.issuer}}
			err := wire.VerifyAuthorizationResponse(expected, q)
			if (err == nil) != tc.valid || !tc.valid && !errors.Is(err, ErrMalformed) {
				t.Fatalf("authorization binding: %v", err)
			}
		})
	}
	if err := wire.VerifyAuthorizationResponse(expected, url.Values{"state": {"random-state", "other"}, "iss": {"https://as.example"}}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate state: %v", err)
	}
}

func TestAuthorizationResponseIssuerSupport(t *testing.T) {
	for _, required := range []bool{false, true} {
		expected := wire.AuthorizationExpectation{State: "random-state", Issuer: "https://as.example", RequireIssuer: required}
		for _, tc := range []struct {
			name, query string
			valid       bool
		}{
			{"absent issuer", "state=random-state", !required},
			{"matching issuer", "state=random-state&iss=https://as.example", true},
			{"different issuer", "state=random-state&iss=https://other.example", false},
			{"empty issuer", "state=random-state&iss=", false},
			{"duplicate issuer", "state=random-state&iss=https://as.example&iss=https://as.example", false},
			{"absent state", "iss=https://as.example", false},
		} {
			t.Run(fmt.Sprintf("required=%t/%s", required, tc.name), func(t *testing.T) {
				q, err := url.ParseQuery(tc.query)
				if err != nil {
					t.Fatal(err)
				}
				err = wire.VerifyAuthorizationResponse(expected, q)
				if (err == nil) != tc.valid || !tc.valid && !errors.Is(err, ErrMalformed) {
					t.Fatalf("issuer support binding: %v", err)
				}
			})
		}
	}
}

func TestTransactionCodePresence(t *testing.T) {
	for _, offered := range []bool{false, true} {
		for _, code := range []string{"", "123456"} {
			err := verifyTxCode(offered, code)
			if (err == nil) != (offered == (code != "")) {
				t.Fatalf("offered=%t code=%q: %v", offered, code, err)
			}
		}
	}
}

func TestDPoPTokenRequired(t *testing.T) {
	for _, required := range []bool{false, true} {
		for _, tokenType := range []string{"DPoP", "dpop", "Bearer", ""} {
			err := verifyTokenType(tokenType, required)
			if (err == nil) != (!required || tokenType == "DPoP" || tokenType == "dpop") {
				t.Fatalf("required=%t token_type=%q: %v", required, tokenType, err)
			}
		}
	}
}

func TestCredentialRequestWithinGrant(t *testing.T) {
	grant := credentialGrant{Identifiers: []string{"one", "two"}, BatchSize: 2}
	for _, tc := range []struct {
		name    string
		request credentialRequest
		valid   bool
	}{
		{"bound", credentialRequest{"one", 2}, true},
		{"fewer proofs", credentialRequest{"two", 1}, true},
		{"missing required identifier", credentialRequest{"", 0}, false},
		{"outside grant", credentialRequest{"other", 1}, false},
		{"too many proofs", credentialRequest{"one", 3}, false},
		{"negative proofs", credentialRequest{"one", -1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyCredentialRequest(tc.request, grant)
			if (err == nil) != tc.valid || !tc.valid && !errors.Is(err, ErrMalformed) {
				t.Fatalf("request grant: %v", err)
			}
		})
	}
}

func TestCredentialRequestWithoutBatch(t *testing.T) {
	for _, count := range []int{0, 1, 2} {
		err := verifyCredentialRequest(credentialRequest{ProofCount: count}, credentialGrant{})
		if (err == nil) != (count <= 1) || count > 1 && !errors.Is(err, ErrMalformed) {
			t.Fatalf("absent batch, proofs=%d: %v", count, err)
		}
	}
}
