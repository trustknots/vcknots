package architecture_test

import (
	"context"
	"errors"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet/internal/testkit"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/format/wasm"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/key/keytest"
	"github.com/trustknots/vcknots/wallet/keystore/soft"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
	clientdid "github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/did"
	clientfederation "github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/federation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/verifierattestation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509hash"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/clientid/x509sandns"
	"github.com/trustknots/vcknots/wallet/repotest"
	"github.com/trustknots/vcknots/wallet/status/bitstring"
	"github.com/trustknots/vcknots/wallet/status/tokenlist"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
	"github.com/trustknots/vcknots/wallet/storage/mem"
	issuerdid "github.com/trustknots/vcknots/wallet/trust/resolve/did"
	issuerfederation "github.com/trustknots/vcknots/wallet/trust/resolve/federation"
	"github.com/trustknots/vcknots/wallet/trust/resolve/jwtvcissuer"
	issuerx509 "github.com/trustknots/vcknots/wallet/trust/resolve/x509"
	"github.com/trustknots/vcknots/wallet/trust/roots/static"
)

func constructed[T any](value T, err error) func(*testing.T) any {
	return func(t *testing.T) any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

// TestConstructionContract requires zero services to refuse every operation with ErrConfig before input checks, unless documented usable.
// Only pointer-returning services test nil; value services and domain values use &T{}, preserving domain refusals.
// Public structs existing only on non-host targets are forbidden because they cannot get a runtime row.
func TestConstructionContract(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	roots, err := static.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{}
	metadata, err := sdjwtvc.NewHTTPTypeMetadata(client)
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(wallet.Options{Repository: mem.New(), PresentationPolicy: presentation.Policy{Prefixes: []presentation.Prefix{presentation.PrefixX509Hash}}})
	if err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(t.TempDir(), "wallet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})

	rows := []constructionCase{
		{kind: "service", newValue: func(*testing.T) any {
			return abi.NewOpTable(func(string) (abi.HostFunc, error) { return nil, wallet.ErrConfig })
		}},
		{kind: "service", newValue: func(*testing.T) any { return w.Presentations() }},
		{kind: "service", newValue: func(*testing.T) any { return w.Credentials() }},
		{kind: "service", newValue: func(*testing.T) any { return w.Issuances() }},
		{kind: "service", newValue: func(*testing.T) any { return w }, zeroAnswers: map[string]bool{"Presentations": true, "Credentials": true, "Issuances": true}},
		{kind: "service", newValue: constructed(ldpvc.New(ldpvc.Options{}))},
		{kind: "service", newValue: constructed(sdjwtvc.New(sdjwtvc.Options{TypeMetadata: metadata}))},
		{kind: "service", newValue: func(*testing.T) any { return sdjwtvc.WithRequiredMetadata() }, usableZero: func(t *testing.T) {
			if f, err := sdjwtvc.NewFormat(metadata, sdjwtvc.Option{}); f != nil || !errors.Is(err, wallet.ErrConfig) {
				t.Fatalf("NewFormat with zero Option = %v, %v; want nil, ErrConfig", f, err)
			}
		}},
		{kind: "service", newValue: func(t *testing.T) any {
			binary, err := os.ReadFile("../../format/wasm/testdata/plugin.wasm")
			if err != nil {
				t.Fatal(err)
			}
			format, err := wasm.New(t.Context(), binary, "xtest", wasm.Options{Timeout: wasm.DefaultTimeout})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := format.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			return format
		}, zeroAnswers: map[string]bool{"ID": true}},
		{kind: "service", newValue: func(*testing.T) any { return metadata }},
		{kind: "service", newValue: constructed(tokenlist.New(tokenlist.Options{Client: client}))},
		{kind: "service", newValue: constructed(bitstring.New(bitstring.Options{Client: client}))},
		{kind: "service", newValue: constructed(issuerdid.New(issuerdid.Options{Methods: []string{"key"}}))},
		{kind: "service", newValue: constructed(issuerfederation.New(issuerfederation.Options{Roots: roots, Client: client}))},
		{kind: "service", newValue: constructed(jwtvcissuer.New(jwtvcissuer.Options{Client: client}))},
		{kind: "service", newValue: constructed(issuerx509.New(issuerx509.Options{Roots: roots}))},
		{kind: "service", newValue: constructed(oid4vci.New(w, client, oid4vci.Options{}))},
		{kind: "service", newValue: func(*testing.T) any { return &oid4vci.Flow{} }, zeroAnswers: map[string]bool{"Offer": true, "NextAttemptAt": true}},
		{kind: "service", newValue: constructed(oid4vp.New(w, client, oid4vp.Options{}))},
		{kind: "service", newValue: func(*testing.T) any { return &oid4vp.Exchange{} }},
		{kind: "service", newValue: constructed(clientdid.New(clientdid.Options{Methods: []string{"key"}}))},
		{kind: "service", newValue: constructed(clientfederation.New(clientfederation.Options{Roots: roots, Client: client}))},
		{kind: "service", newValue: constructed(verifierattestation.New(verifierattestation.Options{Roots: roots}))},
		{kind: "service", newValue: constructed(x509hash.New(x509hash.Options{Roots: roots}))},
		{kind: "service", newValue: constructed(x509sandns.New(x509sandns.Options{Roots: roots}))},
		{kind: "service", newValue: func(*testing.T) any { return db }},
		{kind: "service", newValue: func(*testing.T) any { return mem.New() }, usableZero: func(t *testing.T) { repotest.TestRepository(t, &mem.Repository{}) }},
		{kind: "service", newValue: func(*testing.T) any { return roots }, usableZero: func(t *testing.T) {
			var zero static.RootsOfTrust
			for _, purpose := range []credential.TrustPurpose{credential.TrustPurposeIssuerKeys, credential.TrustPurposeStatusLists, credential.TrustPurposeVerifiers} {
				got, err := zero.Roots(t.Context(), purpose)
				if err != nil || len(got) != 0 {
					t.Fatalf("Roots(%v) = %v, %v; want empty roots", purpose, got, err)
				}
			}
		}},
		{kind: "service", newValue: func(*testing.T) any { return &soft.Store{} }, usableZero: func(t *testing.T) { keytest.TestStore(t, &soft.Store{}) }},
		{kind: "service", newValue: func(*testing.T) any { return &abi.ObjectTable{} }, usableZero: func(t *testing.T) {
			var table abi.ObjectTable
			reference, err := table.Open("object")
			if err != nil {
				t.Fatal(err)
			}
			value, err := table.Resolve(reference)
			if err != nil || value != "object" {
				t.Fatalf("Resolve = %v, %v", value, err)
			}
			if err := table.Release(reference); err != nil {
				t.Fatal(err)
			}
			if _, err := table.Resolve(reference); !errors.Is(err, abi.ErrReference) {
				t.Fatalf("released reference = %v", err)
			}
		}},
		{kind: "domain", newValue: func(*testing.T) any { return &oid4vp.SignedRequest{} }, refusals: map[string]error{"ProtectedHeader": presentation.ErrMalformed}},
		{kind: "domain", newValue: func(*testing.T) any { return &key.PublicKey{} }, messages: map[string]string{
			"MarshalJSON": "key: zero PublicKey holds no key", "Thumbprint": "key: zero PublicKey holds no key", "CryptoKey": "key: zero PublicKey holds no key", "UnmarshalJSON": "key: decode PublicKey: unexpected end of JSON input",
		}},
		{kind: "domain", newValue: func(*testing.T) any { return &credential.Credential{} }, messages: map[string]string{
			"CheckUsable": "credential: zero Credential", "WithStatus": "credential: status check for a reference the credential does not carry",
		}},
		{kind: "domain", newValue: func(*testing.T) any { return &credential.ParsedCredential{} }},
		{kind: "domain", newValue: func(*testing.T) any { return &presentation.Session{} }, refusals: map[string]error{
			"Restore": presentation.ErrState, "Select": presentation.ErrState, "View": presentation.ErrState, "Approve": presentation.ErrState, "Presentations": presentation.ErrState, "Decline": presentation.ErrState, "Declined": presentation.ErrState, "Complete": presentation.ErrState,
		}},
		{kind: "domain", newValue: func(*testing.T) any { return &issuance.Issuance{} }, refusals: map[string]error{
			"BindKeys": issuance.ErrTransition, "CheckCanBindKeys": issuance.ErrTransition, "Add": issuance.ErrTransition, "Defer": issuance.ErrTransition, "Resume": issuance.ErrTransition, "Complete": issuance.ErrTransition, "Fail": issuance.ErrTransition, "FailByUser": issuance.ErrTransition,
		}},
	}
	covered := map[string]bool{}
	for _, row := range rows {
		configured := reflect.ValueOf(row.newValue(t))
		pointerService := configured.Kind() == reflect.Pointer
		if !pointerService {
			value := reflect.New(configured.Type())
			value.Elem().Set(configured)
			configured = value
		}
		typ := configured.Type().Elem()
		name := typ.PkgPath() + "." + typ.Name()
		if covered[name] {
			t.Fatalf("duplicate construction row: %s", name)
		}
		covered[name] = true
		if row.kind != "service" && row.kind != "domain" {
			t.Fatalf("%s: declare service or domain kind", name)
		}
		t.Run(strings.TrimPrefix(name, module+"/"), func(t *testing.T) {
			if row.usableZero != nil {
				row.usableZero(t)
			}
			for _, receiver := range []struct {
				name  string
				value reflect.Value
				ctx   context.Context
			}{
				{"zero", reflect.New(typ), t.Context()},
				{"nil", reflect.Zero(configured.Type()), t.Context()},
				{"zero cancelled", reflect.New(typ), cancelled},
				{"nil cancelled", reflect.Zero(configured.Type()), cancelled},
			} {
				if receiver.value.IsNil() && (row.kind == "domain" || row.usableZero != nil || !pointerService) {
					continue
				}
				t.Run(receiver.name, func(t *testing.T) {
					for i := 0; i < receiver.value.NumMethod(); i++ {
						method := receiver.value.Type().Method(i)
						t.Run(method.Name, func(t *testing.T) {
							testConstructionMethod(t, row, configured.Method(i), receiver.value.Method(i), receiver.ctx, method.Name)
						})
					}
				})
			}
		})
	}
	for name := range constructionTypes(t) {
		if !covered[name] {
			t.Errorf("exported struct with private fields has no construction row: %s", name)
		}
	}
}

type constructionCase struct {
	kind        string
	newValue    func(*testing.T) any
	usableZero  func(*testing.T)
	refusals    map[string]error
	messages    map[string]string
	zeroAnswers map[string]bool
}

func testConstructionMethod(t *testing.T, row constructionCase, configured, method reflect.Value, ctx context.Context, name string) {
	t.Helper()
	defer func() {
		if value := recover(); value != nil {
			t.Fatalf("zero-value method panicked: %v", value)
		}
	}()
	args := make([]reflect.Value, method.Type().NumIn())
	for i := range args {
		args[i] = reflect.Zero(method.Type().In(i))
		if method.Type().In(i) == reflect.TypeFor[context.Context]() {
			args[i] = reflect.ValueOf(ctx)
		}
	}
	out := callMethod(method, args)
	hasError := len(out) > 0 && out[len(out)-1].Type() == reflect.TypeFor[error]()
	if row.kind == "domain" {
		if hasError {
			err := reflectedError(t, out[len(out)-1])
			if want := row.refusals[name]; want != nil {
				if !errors.Is(err, want) {
					t.Fatalf("error = %v; want %v", err, want)
				}
			} else if want, ok := row.messages[name]; !ok || err == nil || err.Error() != want {
				t.Fatalf("error = %v; want declared domain refusal %q", err, want)
			}
		}
		return
	}
	if row.usableZero == nil && hasError {
		err := reflectedError(t, out[len(out)-1])
		if !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("error = %v; want ErrConfig", err)
		}
		for _, result := range out[:len(out)-1] {
			if !result.IsZero() {
				t.Errorf("result = %v; want zero on configuration refusal", result.Interface())
			}
		}
		return
	}
	if row.zeroAnswers[name] {
		for _, result := range out {
			if !result.IsZero() {
				t.Errorf("result = %v; want the documented zero answer", result.Interface())
			}
		}
		return
	}
	want := callMethod(configured, args)
	for i := range out {
		if !reflect.DeepEqual(out[i].Interface(), want[i].Interface()) {
			t.Errorf("result = %v; constructed result = %v", out[i].Interface(), want[i].Interface())
		}
	}
}

func callMethod(method reflect.Value, args []reflect.Value) []reflect.Value {
	if method.Type().IsVariadic() {
		return method.CallSlice(args)
	}
	return method.Call(args)
}

func constructionTypes(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	for _, goos := range targets {
		t.Run(goos, func(t *testing.T) {
			env := targetEnv(t, goos)
			selected := goList(t, env, "-json=ImportPath,Error", "./...")
			args := []string{"-export", "-deps", "-json=ImportPath,Export,Standard,Error"}
			for _, pkg := range selected {
				rel, ok := moduleRel(pkg.ImportPath)
				if ok && !isInternal(rel) && !matches("examples/...", rel) {
					args = append(args, pkg.ImportPath)
				}
			}
			all := goList(t, env, args...)
			exports := map[string]string{}
			for _, p := range all {
				exports[p.ImportPath] = p.Export
			}
			imp := importer.ForCompiler(token.NewFileSet(), "gc", func(path string) (io.ReadCloser, error) {
				if exports[path] == "" {
					return nil, fmt.Errorf("no export data for %s", path)
				}
				return os.Open(exports[path])
			})
			for _, p := range all {
				rel, ok := moduleRel(p.ImportPath)
				if !ok || isInternal(rel) || matches("examples/...", rel) {
					continue
				}
				pkg, err := imp.Import(p.ImportPath)
				if err != nil {
					t.Fatalf("import %s: %v", p.ImportPath, err)
				}
				for _, name := range pkg.Scope().Names() {
					obj, ok := pkg.Scope().Lookup(name).(*types.TypeName)
					if !ok || !obj.Exported() {
						continue
					}
					underlying := types.Unalias(obj.Type())
					fields, ok := underlying.Underlying().(*types.Struct)
					if !ok {
						continue
					}
					key := p.ImportPath + "." + name
					if named, ok := underlying.(*types.Named); ok {
						key = named.Obj().Pkg().Path() + "." + named.Obj().Name()
					}
					for field := range fields.Fields() {
						if !field.Exported() {
							names[key] = true
							break
						}
					}
				}
			}
		})
	}
	return names
}

func reflectedError(t *testing.T, value reflect.Value) error {
	t.Helper()
	if value.IsNil() {
		return nil
	}
	return testkit.RequireType[error](t, value.Interface())
}
