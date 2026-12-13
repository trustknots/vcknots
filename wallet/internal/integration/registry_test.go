package integration_test

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
)

type registryFormat struct{ wallet.Format }

func (f registryFormat) Parse(ctx context.Context, raw []byte) (credential.ParsedCredential, error) {
	parsed, err := f.Format.Parse(ctx, raw)
	if err != nil {
		return credential.ParsedCredential{}, err
	}
	parsed.Claims["address"] = map[string]any{"street": "private-Street"}
	parsed.Claims["nationalities"] = []any{"private-Nation", "private-Other"}
	parsed.Claims["age"] = 781
	parsed.Claims["active"] = true
	parsed.Claims["empty_object"] = map[string]any{}
	parsed.Claims["empty_array"] = []any{}
	return credential.NewParsedCredential(raw, parsed)
}

func registryWallet(t *testing.T, formatLabels bool) *wallet.Wallet {
	t.Helper()
	o, f, resolver := scenario.Options(t)
	o.Formats = []wallet.Format{registryFormat{f}}
	for n, name := range []string{"private-Ada", "private-Grace", "private-Linus"} {
		raw := scenario.Sign(t, scenario.Payload{Name: name})
		parsed, err := o.Formats[0].Parse(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := f.VerifyProof(t.Context(), raw, []credential.ResolvedKeys{resolver.Keys}, credential.VerificationTime{Now: fixture.Now})
		if err != nil {
			t.Fatal(err)
		}
		v := credential.Verification{KeyResolution: resolver.Keys.KeyResolution, Issuer: resolver.Keys.Identity, Root: resolver.Keys.Root, Algorithm: proof.Algorithm, RawDigest: proof.RawDigest, At: proof.At}
		v.Meta = map[string][][]string{"vct_values": {{"https://issuer.example/PID"}}}
		v.Display = []credential.Display{{Locale: "en", Name: "PID"}, {Locale: "ja", Name: "身分証"}, {Name: "Identity"}}
		labels := []credential.ClaimDisplay{{Path: credential.ClaimPath{"name"}, Locale: "en", Label: "Name"}, {Path: credential.ClaimPath{"name"}, Locale: "ja", Label: "氏名"}}
		if formatLabels {
			v.ClaimDisplay = labels
		}
		dataset := credential.DatasetID("dataset-A")
		if n == 2 {
			dataset = "dataset-B"
		}
		c, err := credential.Accept(parsed, v, nil, o.CredentialPolicy, credential.Expectation{
			Dataset: dataset, Issuance: credential.IssuanceSnapshot{
				ClaimDisplay: labels, Display: []credential.Display{{Name: "issuance fallback"}},
			},
		}, fixture.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.Repository.Add(t.Context(), []credential.Record{c.Record()}, wallet.GrantWrite{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	w, err := wallet.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestRegistryOnePerDataset(t *testing.T) {
	w := registryWallet(t, true)
	entries, err := w.Credentials().RegistryEntries(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].ID != "dataset-A" || entries[1].ID != "dataset-B" {
		t.Fatalf("registry datasets: %+v", entries)
	}
	for _, entry := range entries {
		if entry.Format != "signed" || !reflect.DeepEqual(entry.Meta["vct_values"], [][]string{{"https://issuer.example/PID"}}) || len(entry.ClaimDisplay) != 9 || len(entry.Display) != 3 {
			t.Fatalf("registry metadata: %+v", entry)
		}
		for _, path := range []credential.ClaimPath{{"name"}, {"address", "street"}, {"nationalities", 0}, {"nationalities", 1}, {"age"}, {"active"}, {"empty_object"}, {"empty_array"}} {
			if !slices.ContainsFunc(entry.ClaimDisplay, func(label credential.ClaimDisplay) bool { return label.Path.Equal(path) }) {
				t.Fatalf("registry omitted claim path %v: %+v", path, entry.ClaimDisplay)
			}
		}
	}
}

func TestRegistryHasNoClaimValues(t *testing.T) {
	entries, err := registryWallet(t, true).Credentials().RegistryEntries(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for n := 0; n < v.NumField(); n++ {
				walk(v.Field(n))
			}
		case reflect.Slice, reflect.Array:
			for n := 0; n < v.Len(); n++ {
				walk(v.Index(n))
			}
		case reflect.Map:
			iter := v.MapRange()
			for iter.Next() {
				walk(iter.Key())
				walk(iter.Value())
			}
		case reflect.String:
			if slices.Contains([]string{"private-Ada", "private-Grace", "private-Linus", "private-Street", "private-Nation", "private-Other"}, v.String()) {
				t.Fatalf("claim value leaked into registry: %s", v.String())
			}
		case reflect.Int:
			if v.Int() == 781 {
				t.Fatal("numeric claim value leaked into registry")
			}
		case reflect.Bool:
			if v.Bool() {
				t.Fatal("boolean claim value leaked into registry")
			}
		}
	}
	walk(reflect.ValueOf(entries))
}

func TestRegistryLocales(t *testing.T) {
	for _, formatLabels := range []bool{false, true} {
		entries, err := registryWallet(t, formatLabels).Credentials().RegistryEntries(t.Context(), []string{"ja"})
		if err != nil {
			t.Fatal(err)
		}
		if got := entries[0]; len(got.ClaimDisplay) != 8 || got.ClaimDisplay[0].Label != "氏名" || len(got.Display) != 2 || got.Display[0].Name != "身分証" || got.Display[1].Name != "Identity" {
			t.Fatalf("localized registry (format labels %v): %+v", formatLabels, got)
		}
	}
}
