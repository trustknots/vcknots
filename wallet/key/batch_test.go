package key_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/trustknots/vcknots/wallet/key"
)

type fixedAllocator struct {
	refs []key.Ref
	err  error
}

func (a fixedAllocator) Allocate(context.Context, key.AllocationID, key.Spec) ([]key.Ref, error) {
	return a.refs, a.err
}
func (fixedAllocator) Release(context.Context, key.AllocationID) error        { return nil }
func (fixedAllocator) Retire(context.Context, key.AllocationID, string) error { return nil }

func publicRef(t *testing.T, id string, public any, alg key.Algorithm) key.Ref {
	t.Helper()
	raw, err := jose.JSONWebKey{Key: public}.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	p, err := key.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key.Ref{ID: id, Public: p, Algorithm: alg}
}

func TestAllocateExposesOnlyACompleteValidBatch(t *testing.T) {
	ec := func(id string) key.Ref {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return publicRef(t, id, &k.PublicKey, key.AlgorithmES256)
	}
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := key.Spec{Algorithm: key.AlgorithmES256, Count: 2, Use: key.UseCredentialBinding}
	a, b := ec("a"), ec("b")
	sameKey := a
	sameKey.ID = "c"
	mislabelled := publicRef(t, "d", edPublic, key.AlgorithmES256)
	otherAlg := b
	otherAlg.Algorithm = key.AlgorithmES384
	cause := errors.New("host refused")
	for name, tt := range map[string]struct {
		refs []key.Ref
		err  error
	}{
		"refs with an error":     {[]key.Ref{a, b}, cause},
		"cancelled with refs":    {[]key.Ref{a}, context.Canceled},
		"partial batch":          {[]key.Ref{a}, nil},
		"extra key":              {[]key.Ref{a, b, ec("e")}, nil},
		"repeated ID":            {[]key.Ref{a, a}, nil},
		"empty ID":               {[]key.Ref{a, {Public: b.Public, Algorithm: b.Algorithm}}, nil},
		"repeated public key":    {[]key.Ref{a, sameKey}, nil},
		"Ref algorithm differs":  {[]key.Ref{a, otherAlg}, nil},
		"public key of an alias": {[]key.Ref{a, mislabelled}, nil},
		"zero public key":        {[]key.Ref{a, {ID: "z", Algorithm: key.AlgorithmES256}}, nil},
	} {
		refs, err := key.Allocate(t.Context(), fixedAllocator{tt.refs, tt.err}, "id", spec)
		if refs != nil || err == nil {
			t.Errorf("%s: Allocate = %d keys, %v; want no Ref and an error", name, len(refs), err)
		}
		if tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%s: Allocate error %v lost its cause %v", name, err, tt.err)
		}
	}
	refs, err := key.Allocate(t.Context(), fixedAllocator{refs: []key.Ref{a, b}}, "id", spec)
	if err != nil || len(refs) != 2 {
		t.Fatalf("Allocate of a valid batch = %d keys, %v", len(refs), err)
	}
}
