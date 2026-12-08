package mdoc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/formattest"
	"github.com/trustknots/vcknots/wallet/format/mdoc"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	"github.com/trustknots/vcknots/wallet/trust"
)

const docType = "example.mdoc"

type documentFixture struct {
	raw    []byte
	auth   cbor.RawMessage
	items  []cbor.RawMessage
	issuer key.PublicKey
	holder key.Ref
	store  *soft.Store
	at     credential.VerificationTime
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := cbor.Marshal(value)
	require.NoError(t, err)
	return raw
}

func newDocument(t *testing.T, usages ...asn1.ObjectIdentifier) documentFixture {
	t.Helper()
	return newDocumentWithValues(t, []any{"example", "example"}, usages...)
}

func newDocumentWithValues(t *testing.T, values []any, usages ...asn1.ObjectIdentifier) documentFixture {
	t.Helper()
	f := documentFixture{store: &soft.Store{}}
	refs, err := f.store.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmES256, Use: key.UseCredentialBinding, Count: 1})
	require.NoError(t, err)
	require.Len(t, refs, 1)
	f.holder = refs[0]
	dk, err := f.holder.Public.CryptoKey()
	require.NoError(t, err)
	device, err := cose.NewKeyFromPublic(dk)
	require.NoError(t, err)

	now := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	f.at = credential.VerificationTime{Now: now}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk, err := json.Marshal(jose.JSONWebKey{Key: &issuer.PublicKey})
	require.NoError(t, err)
	f.issuer, err = key.ParsePublicKey(jwk)
	require.NoError(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Document signer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if len(usages) == 0 {
		usages = []asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 2}}
	}
	eku, err := asn1.Marshal(usages)
	require.NoError(t, err)
	cert.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &issuer.PublicKey, issuer)
	require.NoError(t, err)

	digests := make(map[int][]byte)
	for i, name := range []string{"given_name", "family_name"} {
		encoded := encode(t, map[string]any{
			"digestID": i, "random": bytes.Repeat([]byte{byte(i)}, 16),
			"elementIdentifier": name, "elementValue": values[i],
		})
		item := encode(t, cbor.Tag{Number: 24, Content: encoded})
		digest := sha256.Sum256(item)
		digests[i] = digest[:]
		f.items = append(f.items, item)
	}
	date := func(value time.Time) cbor.Tag { return cbor.Tag{Number: 0, Content: value.Format(time.RFC3339)} }
	mso := encode(t, map[string]any{
		"version": "1.0", "docType": docType, "digestAlgorithm": "SHA-256",
		"deviceKeyInfo": map[string]any{"deviceKey": device},
		"valueDigests":  map[string]any{docType: digests},
		"validityInfo": map[string]any{
			"signed": date(now.Add(-time.Minute)), "validFrom": date(now), "validUntil": date(now.Add(time.Minute)),
		},
	})
	signer, err := cose.NewSigner(cose.AlgorithmES256, issuer)
	require.NoError(t, err)
	message := cose.UntaggedSign1Message(*cose.NewSign1Message())
	message.Headers.Unprotected[cose.HeaderLabelX5Chain] = der
	message.Payload = encode(t, cbor.Tag{Number: 24, Content: mso})
	require.NoError(t, message.Sign(rand.Reader, nil, signer))
	f.auth, err = message.MarshalCBOR()
	require.NoError(t, err)
	f.raw = issuerSigned(t, f.auth, f.items)
	return f
}

func TestLargeCBORIntegersUseExactJSONNumbers(t *testing.T) {
	belowInt64 := new(big.Int).Lsh(big.NewInt(-1), 64)
	f := newDocumentWithValues(t, []any{uint64(1<<64 - 1), []any{int64(42), uint64(1 << 63), belowInt64}})
	parsed, err := (mdoc.Format{}).Parse(t.Context(), f.raw)
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		"given_name":  jsonv1.Number("18446744073709551615"),
		"family_name": []any{int64(42), jsonv1.Number("9223372036854775808"), jsonv1.Number("-18446744073709551616")},
	}, parsed.Claims[docType])
}

func issuerSigned(t *testing.T, auth cbor.RawMessage, items []cbor.RawMessage) []byte {
	t.Helper()
	raw := encode(t, map[string]any{"issuerAuth": auth, "nameSpaces": map[string]any{docType: items}})
	return []byte(base64.RawURLEncoding.EncodeToString(raw))
}

func invalidIssuerProof(t *testing.T, f documentFixture) []byte {
	t.Helper()
	var auth cose.UntaggedSign1Message
	require.NoError(t, auth.UnmarshalCBOR(f.auth))
	clear(auth.Signature)
	mutated, err := auth.MarshalCBOR()
	require.NoError(t, err)
	return issuerSigned(t, mutated, f.items)
}

func TestIssuerProof(t *testing.T) {
	f := newDocument(t)
	format := mdoc.Format{}
	parsed, err := format.Parse(t.Context(), f.raw)
	require.NoError(t, err)
	require.Equal(t, []string{docType}, parsed.Types)
	require.Len(t, parsed.Disclosure.Items, 2)
	keys := []credential.ResolvedKeys{{Candidates: []key.PublicKey{f.holder.Public, f.issuer}}}
	proof, err := format.VerifyProof(t.Context(), f.raw, keys, f.at)
	require.NoError(t, err)
	require.Equal(t, parsed.Digest(), proof.RawDigest)
	require.Equal(t, []int{1}, proof.Candidates)
	_, err = format.VerifyProof(t.Context(), f.raw, []credential.ResolvedKeys{{Candidates: keys[0].Candidates[:1]}}, f.at)
	require.ErrorIs(t, err, credential.ErrRefused)

	_, err = format.VerifyProof(t.Context(), invalidIssuerProof(t, f), keys, f.at)
	require.ErrorIs(t, err, credential.ErrRefused)
	_, err = format.VerifyProof(t.Context(), f.raw, keys, credential.VerificationTime{Now: f.at.Now.Add(time.Minute)})
	require.NoError(t, err)
	_, err = format.VerifyProof(t.Context(), f.raw, keys, credential.VerificationTime{Now: f.at.Now.Add(time.Minute + time.Nanosecond)})
	require.ErrorIs(t, err, credential.ErrRefused)
}

func TestIssuerProofRequiresDocumentSigningUsage(t *testing.T) {
	format := mdoc.Format{}
	other := newDocument(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}) // TLS server authentication.
	_, err := format.VerifyProof(t.Context(), other.raw, []credential.ResolvedKeys{{Candidates: []key.PublicKey{other.issuer}}}, other.at)
	require.ErrorIs(t, err, credential.ErrRefused)

	mdoc := newDocument(t, asn1.ObjectIdentifier{1, 0, 23220, 4, 1, 2})
	_, err = format.VerifyProof(t.Context(), mdoc.raw, []credential.ResolvedKeys{{Candidates: []key.PublicKey{mdoc.issuer}}}, mdoc.at)
	require.NoError(t, err)
}

func TestIssuerItemIntegrityProperty(t *testing.T) {
	f := newDocument(t)
	format := mdoc.Format{}
	wire, err := base64.RawURLEncoding.DecodeString(string(f.raw))
	require.NoError(t, err)
	offsets := make([]int, len(f.items))
	for i, item := range f.items {
		offsets[i] = bytes.Index(wire, item)
		require.GreaterOrEqual(t, offsets[i], 0)
	}
	rapid.Check(t, func(rt *rapid.T) {
		i := rapid.IntRange(0, len(f.items)-1).Draw(rt, "item")
		at := offsets[i] + rapid.IntRange(0, len(f.items[i])-1).Draw(rt, "byte")
		tampered := bytes.Clone(wire)
		tampered[at] ^= 1 << rapid.Uint8Range(0, 7).Draw(rt, "bit")
		_, err := format.Parse(t.Context(), []byte(base64.RawURLEncoding.EncodeToString(tampered)))
		require.ErrorIs(rt, err, credential.ErrMalformed)
	})
}

func TestDeviceResponse(t *testing.T) {
	f := newDocument(t)
	format := mdoc.Format{}
	transcript := encode(t, []any{nil, nil, []any{"example", []byte("verifier A")}})
	in := presentation.TokenInput{
		Raw: f.raw, SessionTranscript: transcript, Holder: &f.holder,
		Disclose: []credential.ClaimPath{{docType, "given_name"}}, Algorithms: []string{"-7"},
	}
	vp, err := format.CreatePresentation(t.Context(), in, f.holder.Signer(f.store))
	require.NoError(t, err)
	require.True(t, vp.KeyBound)
	require.Equal(t, in.Disclose, vp.Disclosed)
	var token string
	require.NoError(t, json.Unmarshal(vp.Token, &token))
	raw, err := base64.RawURLEncoding.DecodeString(token)
	require.NoError(t, err)
	var response struct {
		Version string `cbor:"version"`
		Status  int    `cbor:"status"`
		Docs    []struct {
			DocType string `cbor:"docType"`
			Issuer  struct {
				Auth  cbor.RawMessage              `cbor:"issuerAuth"`
				Items map[string][]cbor.RawMessage `cbor:"nameSpaces"`
			} `cbor:"issuerSigned"`
			Device struct {
				Namespaces cbor.RawMessage            `cbor:"nameSpaces"`
				Auth       map[string]cbor.RawMessage `cbor:"deviceAuth"`
			} `cbor:"deviceSigned"`
		} `cbor:"documents"`
	}
	require.NoError(t, cbor.Unmarshal(raw, &response))
	require.Equal(t, "1.0", response.Version)
	require.Zero(t, response.Status)
	require.Len(t, response.Docs, 1)
	doc := response.Docs[0]
	require.Equal(t, docType, doc.DocType)
	require.Equal(t, f.auth, doc.Issuer.Auth)
	require.Equal(t, map[string][]cbor.RawMessage{docType: {f.items[0]}}, doc.Issuer.Items)
	var proof cose.UntaggedSign1Message
	require.NoError(t, proof.UnmarshalCBOR(doc.Device.Auth["deviceSignature"]))
	require.Nil(t, proof.Payload)
	public, err := f.holder.Public.CryptoKey()
	require.NoError(t, err)
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, public)
	require.NoError(t, err)
	payload := func(transcript cbor.RawMessage) []byte {
		value := encode(t, []any{"DeviceAuthentication", transcript, doc.DocType, doc.Device.Namespaces})
		return encode(t, cbor.Tag{Number: 24, Content: value})
	}
	proof.Payload = payload(transcript)
	require.NoError(t, proof.Verify(nil, verifier))
	proof.Payload = payload(encode(t, []any{nil, nil, "different handover"}))
	require.Error(t, proof.Verify(nil, verifier))

	in.Disclose = []credential.ClaimPath{{docType, "unapproved"}}
	_, err = format.CreatePresentation(t.Context(), in, f.holder.Signer(f.store))
	require.ErrorIs(t, err, presentation.ErrNotDisclosable)
	in.Disclose = nil
	in.Algorithms = []string{"-35"}
	_, err = format.CreatePresentation(t.Context(), in, f.holder.Signer(f.store))
	require.ErrorIs(t, err, presentation.ErrRefused)
}

type documentIssuerResolver struct{ issuer key.PublicKey }

func (r documentIssuerResolver) KeyResolution() credential.KeyResolution {
	return credential.KeyResolutionX5C
}

func (r documentIssuerResolver) Resolve(context.Context, credential.ResolveRequest) (credential.ResolvedKeys, error) {
	return credential.ResolvedKeys{
		KeyResolution: credential.KeyResolutionX5C,
		Identity:      credential.KeyIdentity{Kind: credential.KeyIdentityKindURL, Value: "https://issuer.example"},
		Candidates:    []key.PublicKey{r.issuer},
	}, nil
}

func TestMdocApprovalIncludesRequiredDeviceProof(t *testing.T) {
	f := newDocument(t)
	format := mdoc.Format{}
	options := wallet.Options{
		Repository: mem.New(), Keys: f.store, Formats: []wallet.Format{format},
		KeyResolvers:       []trust.KeyResolver{documentIssuerResolver{issuer: f.issuer}},
		CredentialPolicy:   credential.Policy{Formats: []string{format.ID()}, SigningAlgorithms: []string{"ES256"}, Issuers: []credential.IssuerRule{{KeyResolution: credential.KeyResolutionX5C}}},
		PresentationPolicy: presentation.Policy{AllowUnsignedDCAPI: true, Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
		Now:                func() time.Time { return f.at.Now },
	}
	w, err := wallet.New(options)
	require.NoError(t, err)
	stored, err := w.Credentials().Import(t.Context(), f.raw, format.ID(), f.holder)
	require.NoError(t, err)
	req := presentation.Request{
		Channel: presentation.ChannelDCAPI, Origin: "https://verifier.example", Nonce: "nonce",
		SessionTranscript: encode(t, []any{nil, nil, []any{"example", []byte("verifier")}}),
		Algorithms:        map[string][]string{format.ID(): {"-7"}},
		Query:             presentation.Query{Credentials: []presentation.CredentialQuery{{ID: "mdoc", Format: format.ID(), Meta: map[string][][]string{"doctype_value": {{docType}}}}}},
	}
	session, err := w.Presentations().BeginSession(t.Context(), req)
	require.NoError(t, err)
	require.NoError(t, session.Select([]presentation.Selection{{QueryID: "mdoc", CredentialID: stored.ID}}, nil))
	require.NoError(t, session.Approve(session.Snapshot().Version))
	require.True(t, session.Snapshot().Selections[0].KeyBinding)
	out, err := w.Presentations().CreateTokens(t.Context(), session)
	require.NoError(t, err, "wallet approved a selection it cannot present")
	require.Len(t, out, 1)
	require.True(t, out[0].KeyBound)

	// Simulate a session approved before the format's binding requirement was available.
	options.Formats = []wallet.Format{struct{ wallet.Format }{format}}
	old, err := wallet.New(options)
	require.NoError(t, err)
	earlier, err := old.Presentations().BeginSession(t.Context(), req)
	require.NoError(t, err)
	require.NoError(t, earlier.Select([]presentation.Selection{{QueryID: "mdoc", CredentialID: stored.ID}}, nil))
	require.NoError(t, earlier.Approve(earlier.Snapshot().Version))
	saved := earlier.Snapshot()
	require.False(t, saved.Selections[0].KeyBinding)
	legacyInput := wallet.SessionInput{
		ID: earlier.ID(), Selections: saved.Selections, SnapshotVersion: saved.Version,
		ApprovedVersion: saved.Version, ConsentDigest: saved.ConsentDigest,
	}
	_, err = w.Presentations().RestoreSession(t.Context(), req, legacyInput)
	require.ErrorIs(t, err, presentation.ErrStale)
	_, err = w.Presentations().CreateTokens(t.Context(), earlier)
	require.ErrorIs(t, err, presentation.ErrStale)

	options.Formats, options.Keys = []wallet.Format{format}, nil
	withoutKeys, err := wallet.New(options)
	require.NoError(t, err)
	empty, err := withoutKeys.Presentations().BeginSession(t.Context(), req)
	require.NoError(t, err)
	require.Empty(t, empty.Matches().Queries[0].Answers)
	_, err = withoutKeys.Presentations().RestoreSession(t.Context(), req, legacyInput)
	require.ErrorIs(t, err, presentation.ErrStale)
	require.ErrorIs(t, err, presentation.ErrUnsatisfied)
}

func TestFormatContract(t *testing.T) {
	f := newDocument(t)
	formattest.TestFormat(t, mdoc.Format{}, formattest.Fixture{
		Raw: f.raw, InvalidProofRaw: invalidIssuerProof(t, f), VerificationTime: f.at,
		Keys:      []credential.ResolvedKeys{{Candidates: []key.PublicKey{f.issuer}}},
		WrongKeys: []credential.ResolvedKeys{{Candidates: []key.PublicKey{f.holder.Public}}},
		Store:     f.store, PortCalls: func() int { return 0 }, Disclosed: disclosedMdocClaims,
		TokenInput: presentation.TokenInput{
			Raw: f.raw, Holder: &f.holder, Algorithms: []string{"-7"},
			SessionTranscript: encode(t, []any{nil, nil, []any{"example", []byte("verifier")}}),
			Disclose:          []credential.ClaimPath{{docType, "given_name"}},
		},
	})
}

func disclosedMdocClaims(token []byte) ([]credential.ClaimPath, error) {
	var encoded string
	if err := json.Unmarshal(token, &encoded); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var response struct {
		Documents []struct {
			Issuer struct {
				Namespaces map[string][]cbor.Tag `cbor:"nameSpaces"`
			} `cbor:"issuerSigned"`
		} `cbor:"documents"`
	}
	if err := cbor.Unmarshal(raw, &response); err != nil {
		return nil, err
	}
	var claims []credential.ClaimPath
	for _, doc := range response.Documents {
		for namespace, items := range doc.Issuer.Namespaces {
			for _, item := range items {
				value, ok := item.Content.([]byte)
				if item.Number != 24 || !ok {
					return nil, errors.New("invalid issuer-signed item")
				}
				var data struct {
					Identifier string `cbor:"elementIdentifier"`
				}
				if err := cbor.Unmarshal(value, &data); err != nil {
					return nil, err
				}
				claims = append(claims, credential.ClaimPath{namespace, data.Identifier})
			}
		}
	}
	return claims, nil
}
