package presentation_test

import (
	"errors"
	"reflect"
	"testing"

	wallet "github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestVerifierPolicyValidate(t *testing.T) {
	tests := []struct {
		name     string
		prefixes []presentation.Prefix
		want     error
	}{
		{"x509_hash", []presentation.Prefix{presentation.PrefixX509Hash}, nil},
		{"x509_hash and others", []presentation.Prefix{presentation.PrefixX509SANDNS, presentation.PrefixX509Hash, presentation.PrefixOpenIDFederation}, nil},
		{"none", nil, wallet.ErrConfig},
		{"without x509_hash", []presentation.Prefix{presentation.PrefixX509SANDNS, presentation.PrefixOpenIDFederation}, nil},
		{"with origin", []presentation.Prefix{presentation.PrefixX509Hash, presentation.PrefixOrigin}, wallet.ErrConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertError(t, (presentation.Policy{Prefixes: tt.prefixes}).Validate(), tt.want)
		})
	}
}

func TestVerifierPolicyBeforeParameters(t *testing.T) {
	p := presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}
	r := presentation.Request{Channel: presentation.ChannelRedirect, Verifier: presentation.Verifier{Authentications: []presentation.Authentication{{Prefix: presentation.PrefixRedirectURI, ClientID: "redirect_uri:https://verifier.example/response"}}}}
	if err := p.CheckVerifierAllowed(r); !errors.Is(err, presentation.ErrPrefix) {
		t.Fatalf("parameter error skipped verifier policy: %v", err)
	}
	r.Verifier.Authentications[0] = presentation.Authentication{Prefix: presentation.PrefixX509Hash, ClientID: "x509_hash:verifier"}
	if err := p.CheckVerifierAllowed(r); err != nil {
		t.Fatalf("parameter validation leaked into verifier policy: %v", err)
	}
}

func TestRequestPreservesAdapterProofAudience(t *testing.T) {
	req := presentation.Request{
		Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example",
		ProofAudience: "expected-recipient",
	}
	if got := req.Audience(); got != "expected-recipient" {
		t.Fatalf("Audience() = %q", got)
	}
	const originID = "origin:https://verifier.example"
	if got := req.VerifierID(); got != originID {
		t.Fatalf("VerifierID() = %q", got)
	}
	req.ProofAudience = ""
	if req.Audience() != originID || req.VerifierID() != originID {
		t.Fatalf("legacy Audience() = %q, VerifierID() = %q", req.Audience(), req.VerifierID())
	}
}

// An unsigned request carries no identity, and a multi-signed one shows each verified claim once (S7).
func TestVerifierIdentity(t *testing.T) {
	org := presentation.IdentityClaim{Attribute: "organization", Value: "Verifier GmbH", Source: presentation.SourceCertificate}
	entity := presentation.IdentityClaim{Attribute: "entity_id", Value: "https://verifier.example", Source: presentation.SourceFederation}
	v := presentation.Verifier{Authentications: []presentation.Authentication{
		{Prefix: presentation.PrefixX509Hash, ClientID: "x509_hash:a", Identity: []presentation.IdentityClaim{org}},
		{Prefix: presentation.PrefixOpenIDFederation, ClientID: "openid_federation:https://verifier.example", Identity: []presentation.IdentityClaim{entity, org}},
	}}
	if got := v.Identity(); !reflect.DeepEqual(got, []presentation.IdentityClaim{org, entity}) {
		t.Fatalf("Identity() = %+v, want each verified claim once", got)
	}
	if got := (presentation.Verifier{}).Identity(); got != nil {
		t.Fatalf("unsigned Identity() = %+v, want none", got)
	}
}

func TestNewSessionRefusals(t *testing.T) {
	f := newFixtures(t)
	dcapi := func(r *presentation.Request) {
		r.Channel = presentation.ChannelDCAPI
		r.Origin = "https://verifier.example"
	}
	td := []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
	tests := []struct {
		name   string
		edit   func(*presentation.Request)
		policy presentation.Policy
		cs     []presentation.Candidate
		noID   bool
		want   error
	}{
		{name: "redirect, one authentication", edit: func(*presentation.Request) {}},
		{name: "empty session id", edit: func(*presentation.Request) {}, noID: true, want: errArgument},
		{name: "empty nonce", edit: func(r *presentation.Request) { r.Nonce = "" }, want: presentation.ErrMalformed},
		{name: "unknown channel", edit: func(r *presentation.Request) { r.Channel = 0 }, want: errArgument},
		{name: "DC API signed", edit: dcapi},
		{name: "DC API without origin", edit: func(r *presentation.Request) { dcapi(r); r.Origin = "" }, want: presentation.ErrMalformed},
		{name: "DC API unsigned", edit: func(r *presentation.Request) { dcapi(r); r.Verifier.Authentications = nil }, want: presentation.ErrUnauthenticated},
		{
			name:   "DC API unsigned, allowed",
			edit:   func(r *presentation.Request) { dcapi(r); r.Verifier.Authentications = nil },
			policy: presentation.Policy{Prefixes: policy.Prefixes, AllowUnsignedDCAPI: true},
		},
		{name: "redirect unsigned", edit: func(r *presentation.Request) { r.Verifier.Authentications = nil }, want: presentation.ErrUnauthenticated},
		{
			name: "redirect with two authentications",
			edit: func(r *presentation.Request) {
				r.Verifier.Authentications = append(r.Verifier.Authentications, r.Verifier.Authentications[0])
			},
			want: presentation.ErrUnauthenticated,
		},
		{
			name: "prefix origin",
			edit: func(r *presentation.Request) {
				dcapi(r)
				r.Verifier.Authentications = []presentation.Authentication{{Prefix: presentation.PrefixOrigin, ClientID: "origin:https://verifier.example"}}
			},
			want: presentation.ErrPrefix,
		},
		{
			name: "prefix outside the policy",
			edit: func(r *presentation.Request) {
				r.Verifier.Authentications = []presentation.Authentication{{Prefix: presentation.PrefixX509SANDNS, ClientID: "x509_san_dns:verifier.example"}}
			},
			want: presentation.ErrPrefix,
		},
		{
			name: "opaque authenticated verifier identifier",
			edit: func(r *presentation.Request) {
				r.Verifier.Authentications[0].ClientID = "Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk"
			},
			want: nil,
		},
		{name: "redirect with a platform origin", edit: func(r *presentation.Request) { r.Origin = "https://verifier.example" }, want: errArgument},
		{
			name: "identity from every authenticating mechanism",
			edit: func(r *presentation.Request) {
				r.Verifier.Authentications[0].Identity = []presentation.IdentityClaim{
					{Attribute: "organization", Value: "Verifier GmbH", Source: presentation.SourceCertificate},
					{Attribute: "entity_id", Value: "https://verifier.example", Source: presentation.SourceFederation},
					{Attribute: "registration", Value: "HRB 1", Source: presentation.SourceVerifierInfo},
				}
			},
		},
		{
			name: "identity from client_metadata",
			edit: func(r *presentation.Request) {
				r.Verifier.Authentications[0].Identity = []presentation.IdentityClaim{{Attribute: "client_name", Value: "Totally Your Bank", Source: "client_metadata"}}
			},
			want: errArgument,
		},
		{
			name: "origin as an identity source",
			edit: func(r *presentation.Request) {
				dcapi(r)
				r.Verifier.Authentications[0].Identity = []presentation.IdentityClaim{{Attribute: "origin", Value: "https://bank.example", Source: "origin"}}
			},
			want: errArgument,
		},
		{name: "empty query", edit: func(r *presentation.Request) { r.Query = presentation.Query{} }, want: presentation.ErrMalformed},
		{name: "transaction data", edit: func(r *presentation.Request) { r.TransactionData = td }},
		{
			name: "transaction data for a query that waives holder binding",
			edit: func(r *presentation.Request) {
				r.TransactionData = td
				r.Query.Credentials[0].RequireKeyBinding = false
			},
			want: presentation.ErrInvalidTransaction,
		},
		{
			name: "transaction data for an unknown query",
			edit: func(r *presentation.Request) {
				r.TransactionData = []presentation.TransactionData{{Type: "payment", CredentialIDs: []string{"other"}, Encoded: "e30", HashAlgorithms: []string{"sha-256"}}}
			},
			want: presentation.ErrInvalidTransaction,
		},
		{name: "policy without authentication prefixes", edit: func(*presentation.Request) {}, policy: presentation.Policy{Prefixes: []presentation.Prefix{}}, want: wallet.ErrConfig},
		{
			name: "two candidates of one credential",
			edit: func(*presentation.Request) {},
			cs:   []presentation.Candidate{{Credential: f.pid}, {Credential: f.pid}},
			want: errArgument,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := redirectRequest(query(pidQuery(claims(path{"given_name"})...)))
			tt.edit(&req)
			p := tt.policy
			if p.Prefixes == nil {
				p = policy
			}
			cs := tt.cs
			if cs == nil {
				cs = f.candidates()
			}
			id := sessionID
			if tt.noID {
				id = ""
			}
			s, err := presentation.NewSession(id, req, p, cs, map[string][]string{"pid": {"sha-256"}})
			assertError(t, err, tt.want)
			if tt.want != nil && !errors.Is(tt.want, errArgument) && !errors.Is(tt.want, wallet.ErrConfig) && !errors.Is(err, presentation.ErrRefused) {
				t.Fatalf("missing ErrRefused: %v", err)
			}
			if err == nil && s.State() != presentation.StateOpen {
				t.Fatalf("State() = %d, want Open", s.State())
			}
		})
	}
}

func TestVerifierPolicyAllowsProfileWithoutX509Hash(t *testing.T) {
	p := presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixDecentralizedIdentifier}}
	r := redirectRequest(presentation.Query{})
	r.Verifier.Authentications = []presentation.Authentication{{
		Prefix: presentation.PrefixDecentralizedIdentifier, ClientID: "decentralized_identifier:did:example:verifier",
	}}
	if err := p.CheckVerifierAllowed(r); err != nil {
		t.Fatal(err)
	}
}
