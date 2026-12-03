package sdjwtvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet/credential"
)

type metadataBytes []byte

func (b metadataBytes) Fetch(context.Context, string) ([]byte, error) { return b, nil }

func FuzzSDJWT(f *testing.F) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"dc+sd-jwt"}`))
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","name","Alice"]`))
	hash := sha256.Sum256([]byte(disclosure))
	payload := []byte(fmt.Sprintf(`{"iss":"https://issuer.example","vct":"https://type.example/id","_sd":[%q]}`, base64.RawURLEncoding.EncodeToString(hash[:])))
	f.Add([]byte(header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".AA~" + disclosure + "~"))
	f.Add([]byte(`{"vct":"urn:example:id","status":{"status_list":{"uri":"https://issuer.example/status","idx":9007199254740993}}}`))
	f.Add([]byte(`{"vct":"urn:example:id","cnf":{"jwk":{"kty":"oct","k":"AA"}}}`))
	f.Add([]byte(""))
	format, err := New(Options{TypeMetadata: metadataBytes(`{}`)})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, input := range [][]byte{raw, []byte(header + "." + base64.RawURLEncoding.EncodeToString(raw) + ".AA~")} {
			parsed, err := format.Parse(t.Context(), input)
			if err != nil {
				if !errors.Is(err, credential.ErrRefused) {
					t.Fatalf("unclassified SD-JWT error: %v", err)
				}
				continue
			}
			if !bytes.Equal(parsed.Raw(), input) || parsed.Format != "dc+sd-jwt" || len(parsed.Types) == 0 {
				t.Fatal("accepted SD-JWT lost raw, format or type")
			}
			encoded, err := json.Marshal(parsed, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			again, err := format.Parse(t.Context(), parsed.Raw())
			if err != nil {
				t.Fatal(err)
			}
			second, err := json.Marshal(again, json.Deterministic(true))
			if err != nil || !bytes.Equal(encoded, second) {
				t.Fatalf("SD-JWT reparse differs: %v", err)
			}
			if _, err := format.Parse(t.Context(), append(bytes.Clone(input), []byte("e30.e30.AA")...)); !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("stored credential accepted trailing KB-JWT: %v", err)
			}
		}
	})
}

func FuzzTypeMetadata(f *testing.F) {
	f.Add([]byte(`{"vct":"https://type.example/id","claims":[{"path":["name",0,null],"mandatory":true,"sd":"always"}]}`))
	f.Add([]byte(`{"vct":"https://type.example/id","extends":"https://type.example/id"}`))
	f.Add([]byte(`{"vct":"https://type.example/id","claims":[{"path":[-1]}]}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		format, err := New(Options{TypeMetadata: metadataBytes(raw), Policy: MetadataPolicyRequired})
		if err != nil {
			t.Fatal(err)
		}
		result, err := format.fetchMetadata(t.Context(), "https://type.example/id", nil, map[string]bool{})
		if err != nil {
			if !errors.Is(err, credential.ErrRefused) {
				t.Fatalf("unclassified metadata error: %v", err)
			}
			return
		}
		if len(result.types) != 1 || result.types[0] != "https://type.example/id" {
			t.Fatal("metadata accepted wrong vct or cyclic extension")
		}
		for _, claim := range result.claims {
			if len(claim.path) == 0 {
				t.Fatal("empty claim metadata path")
			}
			for _, part := range claim.path {
				switch v := part.(type) {
				case nil, string:
				case int:
					if v < 0 {
						t.Fatal("negative claim metadata index")
					}
				default:
					t.Fatalf("claim path type %T", part)
				}
			}
		}
	})
}
