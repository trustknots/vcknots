package mdoc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	json "encoding/json/v2"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/trustknots/vcknots/wallet/format"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/mdocalg"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

type deviceResponse struct {
	Version   string           `cbor:"version"`
	Documents []deviceDocument `cbor:"documents"`
	Status    uint64           `cbor:"status"`
}

type deviceDocument struct {
	DocType string       `cbor:"docType"`
	Issuer  issuerSigned `cbor:"issuerSigned"`
	Device  deviceSigned `cbor:"deviceSigned"`
}

type deviceSigned struct {
	Namespaces cbor.Tag                   `cbor:"nameSpaces"`
	Auth       map[string]cbor.RawMessage `cbor:"deviceAuth"`
}

// CreatePresentation builds a DeviceResponse with the approved issuer disclosures and a detached device signature.
func (Format) CreatePresentation(ctx context.Context, in presentation.TokenInput, sign format.HolderSigner) (presentation.Presentation, error) {
	if in.Holder == nil || sign == nil {
		return presentation.Presentation{}, fmt.Errorf("%w: mdoc requires a device signing key", presentation.ErrRefused)
	}
	if len(in.TransactionData) != 0 {
		return presentation.Presentation{}, fmt.Errorf("%w: mdoc transaction data binding is unavailable", presentation.ErrRefused)
	}
	doc, err := parse(in.Raw)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	bound, err := doc.fields.KeyBinding.Public.Thumbprint()
	if err != nil {
		return presentation.Presentation{}, err
	}
	holder, err := in.Holder.Public.Thumbprint()
	if err != nil || holder != bound {
		return presentation.Presentation{}, fmt.Errorf("%w: mdoc device signing key differs from the issuer-bound key", presentation.ErrRefused)
	}

	selected := issuerSigned{Auth: doc.signed.Auth}
	var disclosed []credential.ClaimPath
	for _, path := range in.Disclose {
		index := slices.IndexFunc(doc.disclosures, func(item disclosure) bool { return item.path.Equal(path) })
		if index < 0 {
			return presentation.Presentation{}, fmt.Errorf("%w: mdoc claim %v", presentation.ErrNotDisclosable, path)
		}
		if slices.ContainsFunc(disclosed, path.Equal) {
			continue
		}
		item := doc.disclosures[index]
		if selected.Namespaces == nil {
			selected.Namespaces = make(map[string][]cbor.RawMessage)
		}
		namespace := item.namespace
		selected.Namespaces[namespace] = append(selected.Namespaces[namespace], item.wire)
		disclosed = append(disclosed, item.path)
	}

	device, err := signDevice(ctx, sign, *in.Holder, in.Algorithms, in.SessionTranscript, doc.mso.DocType)
	if err != nil {
		return presentation.Presentation{}, fmt.Errorf("%w: %w", presentation.ErrRefused, err)
	}
	wire, err := cbor.Marshal(deviceResponse{
		Version:   "1.0",
		Documents: []deviceDocument{{DocType: doc.mso.DocType, Issuer: selected, Device: device}},
	})
	if err != nil {
		return presentation.Presentation{}, err
	}
	token, err := json.Marshal(base64.RawURLEncoding.EncodeToString(wire))
	if err != nil {
		return presentation.Presentation{}, err
	}
	return presentation.Presentation{Disclosed: disclosed, KeyBound: true, Token: token}, nil
}

func signDevice(ctx context.Context, sign format.HolderSigner, ref key.Ref, allowed []string, transcript []byte, docType string) (deviceSigned, error) {
	var elements []cbor.RawMessage
	if err := decoder.Unmarshal(transcript, &elements); err != nil || len(elements) != 3 {
		return deviceSigned{}, fmt.Errorf("mdoc: invalid session transcript")
	}
	alg, err := signatureAlgorithm(ref.Algorithm, allowed)
	if err != nil {
		return deviceSigned{}, err
	}
	public, err := ref.Public.CryptoKey()
	if err != nil {
		return deviceSigned{}, err
	}
	verifier, err := newVerifier(alg, public)
	if err != nil {
		return deviceSigned{}, err
	}
	// DeviceNameSpaces is empty because all claims in this response are issuer-signed.
	namespaces := cbor.Tag{Number: encodedCBOR, Content: []byte{0xa0}}
	input, err := cbor.Marshal([]any{"DeviceAuthentication", cbor.RawMessage(transcript), docType, namespaces})
	if err != nil {
		return deviceSigned{}, err
	}
	payload, err := cbor.Marshal(cbor.Tag{Number: encodedCBOR, Content: input})
	if err != nil {
		return deviceSigned{}, err
	}
	message := cose.UntaggedSign1Message(*cose.NewSign1Message())
	message.Payload = payload
	if err := message.Sign(rand.Reader, nil, deviceSigner{ctx: ctx, sign: sign, alg: alg}); err != nil {
		return deviceSigned{}, err
	}
	if err := message.Verify(nil, verifier); err != nil {
		return deviceSigned{}, fmt.Errorf("mdoc: verify generated device signature: %w", err)
	}
	message.Payload = nil
	signature, err := message.MarshalCBOR()
	if err != nil {
		return deviceSigned{}, err
	}
	return deviceSigned{Namespaces: namespaces, Auth: map[string]cbor.RawMessage{"deviceSignature": signature}}, nil
}

type deviceSigner struct {
	ctx  context.Context
	sign format.HolderSigner
	alg  cose.Algorithm
}

func (s deviceSigner) Algorithm() cose.Algorithm { return s.alg }

func (s deviceSigner) Sign(_ io.Reader, message []byte) ([]byte, error) {
	return s.sign(s.ctx, message)
}

var deviceAlgorithms = map[key.Algorithm][2]cose.Algorithm{
	key.AlgorithmES256: {mdocalg.ESP256, cose.AlgorithmES256},
	key.AlgorithmES384: {mdocalg.ESP384, cose.AlgorithmES384},
	key.AlgorithmES512: {mdocalg.ESP512, cose.AlgorithmES512},
	key.AlgorithmEdDSA: {mdocalg.Ed25519, cose.AlgorithmEdDSA},
}

func signatureAlgorithm(alg key.Algorithm, allowed []string) (cose.Algorithm, error) {
	if candidates, ok := deviceAlgorithms[alg]; ok {
		if allowed == nil {
			return candidates[1], nil
		}
		for _, candidate := range candidates {
			if slices.Contains(allowed, strconv.FormatInt(int64(candidate), 10)) {
				return candidate, nil
			}
		}
	}
	return 0, fmt.Errorf("mdoc: no permitted device signature algorithm for %s", alg)
}

type specifiedVerifier struct {
	cose.Verifier
	alg cose.Algorithm
}

func (v specifiedVerifier) Algorithm() cose.Algorithm { return v.alg }

func newVerifier(alg cose.Algorithm, public crypto.PublicKey) (cose.Verifier, error) {
	legacy := alg
	var curve elliptic.Curve
	switch alg {
	case mdocalg.ESP256, cose.AlgorithmES256:
		legacy, curve = cose.AlgorithmES256, elliptic.P256()
	case mdocalg.ESP384, cose.AlgorithmES384:
		legacy, curve = cose.AlgorithmES384, elliptic.P384()
	case mdocalg.ESP512, cose.AlgorithmES512:
		legacy, curve = cose.AlgorithmES512, elliptic.P521()
	case mdocalg.Ed25519, cose.AlgorithmEdDSA:
		legacy = cose.AlgorithmEdDSA
	default:
		return nil, fmt.Errorf("mdoc: unsupported COSE signature algorithm %d", alg)
	}
	if curve != nil {
		ec, ok := public.(*ecdsa.PublicKey)
		if !ok || ec.Curve != curve {
			return nil, fmt.Errorf("mdoc: COSE algorithm %d requires curve %s", alg, curve.Params().Name)
		}
	}
	verifier, err := cose.NewVerifier(legacy, public)
	if err != nil {
		return nil, err
	}
	return specifiedVerifier{Verifier: verifier, alg: alg}, nil
}
