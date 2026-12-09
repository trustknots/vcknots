package abitest

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/internal/scenario"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// TestLegacyKeyRetirement checks the host callback transport and the
// Repository and Key Store proxies, not a guest operation or version
// negotiation: it discards keys no allocation records through bind's byte
// transport, with repository behind the host Repository port and keys
// behind the host Key Store port. The Wallet sends the
// exact key ID in a retirement request. A refused decision
// reaches no key effect; an accepted one deletes the key and acknowledges it.
func TestLegacyKeyRetirement(t *testing.T, bind func(*testing.T, abi.HostFunc) abi.HostFunc, repository wallet.Repository, keys key.AllocatingStore) {
	t.Helper()
	var retirements []string
	var effects []string
	host := bind(t, func(ctx context.Context, method string, raw []byte) ([]byte, error) {
		var out any
		var err error
		switch method {
		case "key_store.capabilities":
			out = struct {
				KeyStoreVersion string `json:"key_store_version"`
			}{abi.KeyStoreWireVersion}
		case "key_store.delete":
			effects = append(effects, method)
			var request abi.Request
			if err := abi.Unmarshal(raw, &request); err != nil {
				return nil, err
			}
			var ids []string
			if err := abi.Unmarshal(request.Input, &ids); err != nil {
				return nil, err
			}
			out, err = struct{}{}, keys.Delete(ctx, ids...)
		default:
			var request abi.RepositoryRequest
			if err := abi.Unmarshal(raw, &request); err != nil {
				return nil, err
			}
			if err := abi.ValidateRepositoryRequest(method, request); err != nil {
				return nil, err
			}
			if method == "repository.retire_unallocated_key" {
				var in struct {
					KeyID string `json:"key_id"`
				}
				if err := abi.Unmarshal(request.Input, &in); err != nil {
					return nil, err
				}
				retirements = append(retirements, in.KeyID)
			}
			out, err = scenario.RepositoryOutput(ctx, repository, method, request.Input)
		}
		response := abi.Response{Error: abi.NewError(err)}
		if err == nil {
			if response.Output, err = abi.Marshal(out); err != nil {
				return nil, err
			}
		}
		return abi.Marshal(response)
	})
	proxy := abi.NewRepository(host)
	w, err := wallet.New(wallet.Options{
		Repository: proxy, Keys: abi.NewKeyStore(host),
		PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}},
	})
	if err != nil {
		t.Fatal(err)
	}
	refs, err := keys.Generate(t.Context(), key.Spec{Algorithm: key.AlgorithmEdDSA, Count: 2, Use: key.UseDPoP})
	if err != nil {
		t.Fatal(err)
	}
	held, free := refs[0], refs[1]
	record := credential.Record{Schema: credential.RecordSchema, Raw: []byte(t.Name() + "/held"), Dataset: credential.DatasetID(t.Name()), BoundKey: held.ID, Verification: credential.Verification{Issuer: credential.KeyIdentity{Kind: credential.KeyIdentityKindURL}}}
	if _, err := proxy.Add(t.Context(), []credential.Record{record}, wallet.GrantWrite{}, ""); err != nil {
		t.Fatal(err)
	}

	if err := w.Issuances().DeleteUnallocatedGrantKey(t.Context(), held.ID); !errors.Is(err, wallet.ErrConflict) {
		t.Fatalf("DeleteUnallocatedGrantKey of a bound key = %v; want ErrConflict", err)
	}
	if len(effects) != 0 {
		t.Fatalf("a refused decision reached key effects %v", effects)
	}
	if _, err := keys.Sign(t.Context(), held.ID, held.Algorithm, []byte("probe")); err != nil {
		t.Fatalf("the refused key is unusable: %v", err)
	}

	if err := w.Issuances().DeleteUnallocatedGrantKey(t.Context(), free.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(retirements, []string{held.ID, free.ID}) {
		t.Fatalf("retirement requests = %v; want %v", retirements, []string{held.ID, free.ID})
	}
	if !slices.Equal(effects, []string{"key_store.delete"}) {
		t.Fatalf("key effects = %v; want one deletion", effects)
	}
	if _, err := keys.Sign(t.Context(), free.ID, free.Algorithm, []byte("probe")); !errors.Is(err, key.ErrInvalidated) {
		t.Fatalf("the retired key is still usable: %v", err)
	}
	queued, err := proxy.ListPendingKeyDeletions(t.Context())
	if err != nil || slices.Contains(queued, free.ID) {
		t.Fatalf("ListPendingKeyDeletions = %v, %v; want the retired key acknowledged", queued, err)
	}
}
