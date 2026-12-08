package scenario

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"

	"github.com/trustknots/vcknots/wallet/key"
)

const MdocType = "test.mdoc"

func (h *Host) Mdoc() ([]byte, key.Ref) {
	h.T.Helper()
	encode := func(value any) []byte {
		raw, err := cbor.Marshal(value)
		require.NoError(h.T, err)
		return raw
	}
	now := time.Now().UTC().Truncate(time.Second)
	root, err := x509.ParseCertificate(h.Root)
	require.NoError(h.T, err)
	usage, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 2}})
	require.NoError(h.T, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "mdoc signer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: usage, Critical: true}},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, root, h.Private.Public(), h.Private)
	require.NoError(h.T, err)
	tagged := func(v any) cbor.Tag { return cbor.Tag{Number: 24, Content: encode(v)} }
	item := encode(tagged(map[string]any{
		"digestID": 0, "random": []byte("test digest salt"), "elementIdentifier": "given_name", "elementValue": "Ada",
	}))
	digest := sha256.Sum256(item)
	device, err := cose.NewKeyFromPublic(h.Private.Public())
	require.NoError(h.T, err)
	date := func(t time.Time) cbor.Tag { return cbor.Tag{Number: 0, Content: t.Format(time.RFC3339)} }
	auth := cose.UntaggedSign1Message(*cose.NewSign1Message())
	auth.Headers.Unprotected[cose.HeaderLabelX5Chain] = der
	auth.Payload = encode(tagged(map[string]any{
		"version": "1.0", "docType": MdocType, "digestAlgorithm": "SHA-256",
		"deviceKeyInfo": map[string]any{"deviceKey": device},
		"valueDigests":  map[string]map[int][]byte{MdocType: {0: digest[:]}},
		"validityInfo":  map[string]any{"signed": date(now), "validFrom": date(now), "validUntil": date(now.Add(time.Hour))},
	}))
	signer, err := cose.NewSigner(cose.AlgorithmES256, h.Private)
	require.NoError(h.T, err)
	require.NoError(h.T, auth.Sign(rand.Reader, nil, signer))
	raw := encode(map[string]any{
		"issuerAuth": auth,
		"nameSpaces": map[string][]cbor.RawMessage{MdocType: {item}},
	})
	holder := key.Ref{ID: "mdoc-holder", Algorithm: key.AlgorithmES256, Public: h.Public}
	h.Keys[holder.ID] = holder
	return []byte(base64.RawURLEncoding.EncodeToString(raw)), holder
}
