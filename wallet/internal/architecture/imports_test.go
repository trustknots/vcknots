package architecture_test

// Import rules inspect direct imports on each supported target.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/trustknots/vcknots/wallet"

type layer struct {
	paths      []string
	rule       string
	allow      []string
	thirdParty []string
	standard   []string
	pure       bool
}

var layers = []layer{
	{paths: []string{"key"}, rule: "1: key is a leaf", allow: []string{}, thirdParty: []string{"github.com/go-jose/go-jose/v4"}, pure: true},
	{paths: []string{"credential"}, rule: "2: credential imports key and pure policy helpers", allow: []string{"key", "internal/errconfig", "internal/clockskew", "internal/issuertrust"}, thirdParty: []string{}, pure: true},
	{paths: []string{"presentation", "issuance"}, rule: "2: aggregates import credential, key and errconfig", allow: []string{"credential", "key", "internal/errconfig"}, thirdParty: []string{}, pure: true},
	{paths: []string{""}, rule: "3: root imports domains and application helpers", allow: []string{"credential", "presentation", "issuance", "key", "format", "storage", "status", "trust", "internal/credentialverification", "internal/errconfig", "internal/logging", "internal/porterr", "internal/usecase/credential/receive", "internal/usecase/issuance", "internal/usecase/presentation", "internal/usecase/credential/status", "internal/usecase/credential/deletion", "internal/usecase/credential/inventory", "internal/keycleanup"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/errconfig"}, rule: "4: errconfig imports only errors and reflect", allow: []string{}, thirdParty: []string{}, standard: []string{"errors", "reflect"}},
	// Clock skew is shared scalar configuration; owning it in credential would reverse internal dependencies.
	{paths: []string{"internal/clockskew"}, rule: "4: clockskew imports only errconfig", allow: []string{"internal/errconfig"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/numericdate"}, rule: "4: NumericDate verification imports errconfig and clockskew", allow: []string{"internal/errconfig", "internal/clockskew"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/formatwire"}, rule: "4: Format wire codec applies structural validation and adapter-supplied checks", allow: []string{"credential", "key", "presentation", "internal/jsonnumber", "internal/strictjson"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/jsonnumber"}, rule: "4: JSON number decoding imports only the standard library", allow: []string{}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/vcdm"}, rule: "4: VC Data Model values import only the standard library", allow: []string{}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/bslentry"}, rule: "4: BSL entry parser imports only credential and VC Data Model values", allow: []string{"credential", "internal/vcdm"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/credentialproof"}, rule: "4: proof agreement imports the credential model", allow: []string{"credential"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/credentialverification"}, rule: "4: credential verification coordinates proofs and format ports", allow: []string{"credential", "key", "internal/credentialproof", "internal/errconfig", "internal/porterr"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/logging"}, rule: "4: logger defaults use only slog", allow: []string{}, thirdParty: []string{}, standard: []string{"log/slog"}},
	{paths: []string{"internal/keyreservation"}, rule: "4: holder key reservations use storage errors", allow: []string{"storage"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/keycleanup"}, rule: "4: key custody uses the storage and key ports", allow: []string{"credential", "issuance", "key", "storage", "internal/errconfig"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/credential/receive"}, rule: "4: receipt verifies and stores individual credentials", allow: []string{"credential", "issuance", "key", "storage"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/issuance"}, rule: "4: issuance workflow imports models and consumer ports", allow: []string{"credential", "issuance", "key", "storage", "internal/errconfig", "internal/porterr", "internal/keycleanup"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/presentation"}, rule: "4: presentation workflow imports models and consumer ports", allow: []string{"credential", "presentation", "key", "storage", "format", "internal/credentialproof", "internal/errconfig", "internal/porterr"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/credential/status"}, rule: "4: status workflow imports models and consumer ports", allow: []string{"credential", "status", "storage", "internal/credentialproof", "internal/errconfig", "internal/porterr"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/credential/deletion"}, rule: "4: credential deletion imports models and consumer ports", allow: []string{"credential", "key", "storage", "internal/errconfig", "internal/keycleanup"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/issuertrust"}, rule: "4: issuer trust matching uses only standard library values", allow: []string{}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/usecase/credential/inventory"}, rule: "4: inventory uses domain models and consumer ports", allow: []string{"credential"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/dcqlsyntax"}, rule: "4: DCQL syntax validates models at request edges", allow: []string{"credential", "presentation"}, thirdParty: []string{}, pure: true},
	{paths: []string{"internal/testkit/keyjournal"}, rule: "key journal fixture implements the key store port", allow: []string{"key", "internal/jws"}, thirdParty: []string{"github.com/go-jose/go-jose/v4"}},
	{paths: []string{"internal/testkit/didpresentation"}, rule: "DID integration scenario composes the Wallet through public ports", allow: []string{"", "credential", "key", "presentation", "trust", "internal/dataintegrity", "internal/fixture", "internal/jws"}, thirdParty: []string{"github.com/btcsuite/btcd/address/v2/base58", "github.com/go-jose/go-jose/v4"}},
	{paths: []string{"internal/integration/internal/scenario"}, rule: "integration fixtures compose test adapters over public ports", allow: []string{"", "credential", "format", "key", "keystore/soft", "presentation", "storage/mem", "trust", "internal/dataintegrity", "internal/fixture", "internal/jws", "internal/testkit"}, thirdParty: []string{"github.com/go-jose/go-jose/v4"}},
	{paths: []string{"internal/..."}, rule: "4: internal imports key and internal", allow: []string{"key", "internal/..."}},
	{paths: []string{"format/formattest"}, rule: "format contract kit imports only the format port and models", allow: []string{"format", "credential", "presentation", "key"}, thirdParty: []string{}},
	{paths: []string{"storage/repotest"}, rule: "repository contract kit imports only the repository port, its models and errors, and its property-test driver", allow: []string{"storage", "credential", "issuance", "key", "internal/errconfig", "internal/porterr"}, thirdParty: []string{"pgregory.net/rapid"}},
	{paths: []string{"key/keytest"}, rule: "key contract kit imports ports, domains and internal", allow: []string{"", "credential", "presentation", "issuance", "key", "internal/..."}},
	{paths: []string{"protocol/oid4vp"}, rule: "4: oid4vp imports ports, domains, internal", allow: []string{"", "credential", "presentation", "issuance", "key", "internal/...", "protocol/oid4vp/internal/dcql"}},
	{paths: []string{"protocol/oid4vp/internal/dcql"}, rule: "4: DCQL parsing uses the presentation model and shared syntax", allow: []string{"presentation", "internal/dcqlsyntax", "internal/jsonnumber"}, thirdParty: []string{}, pure: true},
	{paths: []string{"format"}, rule: "3: format contracts import only domain models", allow: []string{"credential", "presentation", "key"}, thirdParty: []string{}, pure: true},
	{paths: []string{"storage"}, rule: "3: storage contracts import only the credential, issuance and key models", allow: []string{"credential", "issuance", "key"}, thirdParty: []string{}, pure: true},
	{paths: []string{"storage/internal/boltimage"}, rule: "4: physical images use the record codec, repository snapshots and storage IO", allow: []string{"storage/internal/recordcodec", "internal/errconfig", "internal/porterr", "storage", "credential", "issuance", "key", "storage/internal/repository"}, thirdParty: []string{"go.etcd.io/bbolt", "go.etcd.io/bbolt/errors", "golang.org/x/sys/windows"}},
	{paths: []string{"storage/internal/boltimage/imagetest"}, rule: "bbolt image test fixtures read physical buckets", allow: []string{}, thirdParty: []string{"go.etcd.io/bbolt"}},
	{paths: []string{"storage/recovery"}, rule: "5: recovery composes formats and offline identity over protected images", allow: []string{"storage/internal/recordcodec", "format", "storage", "credential", "key", "internal/didresolve", "internal/errconfig", "storage/internal/repository", "storage/internal/boltimage"}, thirdParty: []string{"go.etcd.io/bbolt"}},
	{paths: []string{"storage/recovery/cmd/recover"}, rule: "5: offline recovery command composes standard formats and recovery", allow: []string{"format", "storage", "internal/errconfig", "internal/porterr", "credential", "storage/recovery", "format/jwtvc", "format/sdjwtvc", "format/ldpvc"}, thirdParty: []string{}},
	{paths: []string{"storage/internal/recordcodec"}, rule: "4: the storage record codec uses only ports and domains", allow: []string{"credential", "key", "storage"}, thirdParty: []string{}, pure: true},
	{paths: []string{"storage/internal/repository"}, rule: "4: repository decisions use ports, domains and the record codec", allow: []string{"storage/internal/recordcodec", "internal/errconfig", "internal/porterr", "storage", "credential", "issuance", "key"}, thirdParty: []string{}, pure: true},
	{paths: []string{"storage/legacy"}, rule: "5: legacy reimport uses the Wallet admission API", allow: []string{"", "credential", "key", "internal/errconfig"}, thirdParty: []string{"go.etcd.io/bbolt"}},
	{paths: []string{"storage/bolt/cmd/convert"}, rule: "4: offline converter imports image conversion and maintenance", allow: []string{"storage/bolt/maintenance", "storage/internal/boltimage"}},
	{paths: []string{"storage/bolt/maintenance"}, rule: "4: offline maintenance owns image inspection and repair", allow: []string{"storage/internal/recordcodec", "internal/errconfig", "internal/porterr", "storage", "credential", "storage/internal/repository", "storage/internal/boltimage"}, thirdParty: []string{"go.etcd.io/bbolt"}},
	{paths: []string{"storage/bolt/..."}, rule: "4: bolt shares physical image and repository mechanisms", allow: []string{"storage/internal/recordcodec", "internal/errconfig", "internal/porterr", "storage", "credential", "issuance", "key", "storage/internal/repository", "storage/internal/boltimage", "internal/keyreservation"}},
	{paths: []string{"storage/mem/..."}, rule: "4: storage adapters share repository decisions", allow: []string{"storage/internal/recordcodec", "internal/errconfig", "internal/porterr", "storage", "credential", "issuance", "key", "storage/internal/repository", "internal/keyreservation"}},
	{paths: []string{"status"}, rule: "3: status ports import only the credential model", allow: []string{"credential", "internal/porterr"}, thirdParty: []string{}, pure: true},
	{paths: []string{"status/internal/..."}, rule: "4: status list resolution imports ports, credential and internal", allow: []string{"status", "credential", "internal/..."}},
	{paths: []string{"status/tokenlist/...", "status/bitstring/..."}, rule: "4: status adapters share status list resolution", allow: []string{"status", "credential", "internal/...", "status/internal/..."}},
	{paths: []string{"trust"}, rule: "3: trust ports import models and shared port errors", allow: []string{"credential", "internal/errconfig", "internal/porterr"}, thirdParty: []string{}, pure: true},
	{paths: []string{"trust/resolve/...", "trust/roots/..."}, rule: "4: trust adapters import trust ports, never the Wallet", allow: []string{"trust", "credential", "key", "internal/..."}},
	{paths: []string{"format/vcdmstatus"}, rule: "4: VCDM status decoding composes pure entry codecs over the credential model", allow: []string{"credential", "internal/bslentry", "internal/vcdm"}, thirdParty: []string{}, pure: true},
	{paths: []string{"format/jwtvc/...", "format/ldpvc/..."}, rule: "4: VCDM format adapters import their ports and VCDM status decoding, never the Wallet", allow: []string{"format", "format/vcdmstatus", "credential", "presentation", "key", "internal/..."}},
	{paths: []string{"format/sdjwtvc/...", "format/mdoc/...", "format/wasm/...", "keystore/soft/..."}, rule: "4: format and key adapters import their ports, never the Wallet", allow: []string{"format", "credential", "presentation", "key", "internal/..."}},
	{paths: []string{"protocol/oid4vci"}, rule: "4: oid4vci calls the public Wallet API and private protocol codecs", allow: []string{"", "format", "credential", "presentation", "issuance", "key", "internal/...", "protocol/oid4vci/internal/wire", "protocol/oid4vci/internal/encryption"}},
	{paths: []string{"protocol/oid4vci/internal/wire"}, rule: "4: issuance messages use only wire and proof primitives", allow: []string{"internal/httpfetch", "internal/jws", "internal/numericdate"}, thirdParty: []string{}, pure: true},
	{paths: []string{"protocol/oid4vci/internal/encryption"}, rule: "4: credential encryption uses message codecs and public key operations", allow: []string{"internal/httpfetch", "key", "protocol/oid4vci/internal/wire"}, thirdParty: []string{"github.com/go-jose/go-jose/v4"}, pure: true},
	{paths: []string{"protocol/oid4vci/internal/integration"}, rule: "OID4VCI integration scenarios have no production imports", allow: []string{}, thirdParty: []string{}, standard: []string{}},
	{paths: []string{"protocol/oid4vci/internal/testkit"}, rule: "OID4VCI fixtures compose Wallets through public ports", allow: []string{"", "credential", "format/sdjwtvc", "presentation", "storage/mem"}, thirdParty: []string{}},
	{
		paths: []string{
			"protocol/oid4vp/clientid/redirecturi/...", "protocol/oid4vp/clientid/x509hash/...", "protocol/oid4vp/clientid/x509sandns/...",
			"protocol/oid4vp/clientid/did/...", "protocol/oid4vp/clientid/federation/...", "protocol/oid4vp/clientid/verifierattestation/...",
		},
		rule: "4: clientid imports oid4vp and trust ports", allow: []string{"trust", "credential", "presentation", "issuance", "key", "internal/...", "protocol/oid4vp"},
	},
	{paths: []string{"profile/haip/..."}, rule: "5: profiles compose adapters", allow: []string{"", "credential", "presentation", "issuance", "key", "format/...", "storage/...", "keystore/...", "trust", "trust/resolve/...", "trust/roots/...", "status/...", "protocol/...", "internal/errconfig"}},
	{paths: []string{"abi"}, rule: "5: ABI imports its handles, application API, ports and domains", allow: []string{"", "abi/internal/handles", "storage", "protocol/...", "profile/...", "format", "trust", "key", "credential", "presentation", "issuance", "internal/jws", "internal/strictjson", "internal/formatwire", "internal/bslentry", "internal/dcqlsyntax", "internal/keyreservation"}},
	{paths: []string{"abi/internal/handles"}, rule: "ABI handle lifetime uses only the standard library", allow: []string{}, thirdParty: []string{}},
	{paths: []string{"abi/internal/contract", "abi/internal/inprocess"}, rule: "ABI test suites have no production dependencies", allow: []string{}},
	{paths: []string{"abi/abitest"}, rule: "ABI contract kit uses repository values and fixtures", allow: []string{"abi/abitest/internal/scenario", "storage", "storage/mem", "storage/repotest", "abi", "", "protocol/oid4vci", "trust", "key", "credential", "presentation", "issuance", "internal/fixture", "internal/testkit/keyjournal"}},
	{paths: []string{"abi/abitest/reftest"}, rule: "ABI reference contracts exercise the Wallet against fixture repositories", allow: []string{"", "abi", "abi/abitest/internal/scenario", "credential", "issuance", "storage", "storage/repotest"}},
	{paths: []string{"abi/abitest/internal/scenario"}, rule: "ABI scenario fixtures use Wallet ports and an in-memory store", allow: []string{"", "abi", "credential", "issuance", "key", "presentation", "protocol/oid4vci", "storage/mem", "trust", "internal/fixture"}},
	{paths: []string{"abi/reference"}, rule: "reference adapter composes repository stores through the ABI", allow: []string{"abi", "abi/internal/handles", "credential", "internal/errconfig", "internal/porterr", "storage", "storage/bolt", "storage/mem"}, thirdParty: []string{"golang.org/x/sync/semaphore"}},
	{paths: []string{"abi/capi"}, rule: "5: C bindings import the ABI and its handle table", allow: []string{"abi", "abi/internal/handles"}},
	{paths: []string{"abi/wasmapi/..."}, rule: "5: bindings import only ABI and their own library", allow: []string{"abi", "abi/wasmapi"}},
	{paths: []string{"examples/..."}, rule: "examples may use public packages"},
}

func matches(pattern, rel string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "/..."); ok {
		return rel == prefix || strings.HasPrefix(rel, prefix+"/")
	}
	return rel == pattern
}

func matchesAny(patterns []string, rel string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return matches(p, rel) })
}

func classify(rel string) (layer, string, bool) {
	useCase := matches("internal/usecase/...", rel)
	for _, l := range layers {
		for _, p := range l.paths {
			if useCase && p != rel {
				continue
			}
			if matches(p, rel) {
				return l, p, true
			}
		}
	}
	return layer{}, "", false
}

func TestUseCasesRequireExplicitLayers(t *testing.T) {
	for _, rel := range []string{
		"internal/usecase/unclassified",
		"internal/usecase/credential/unclassified",
		"internal/usecase/credential/receive/unclassified",
	} {
		if _, pattern, ok := classify(rel); ok {
			t.Errorf("%s matched %q without an explicit layer", rel, pattern)
		}
	}
}

// moduleRel returns path relative to the module and whether it is inside it.
func moduleRel(path string) (string, bool) {
	if path == module {
		return "", true
	}
	return strings.CutPrefix(path, module+"/")
}

func isStandard(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".") && path != "C"
}

// impure reports standard packages that reach the network, the file system or
// a database. net/url and net/netip only parse, so the aggregates may use them.
func impure(path string) bool {
	if path == "net/url" || path == "net/netip" {
		return false
	}
	return matches("net/...", path) || matches("os/...", path) || matches("database/...", path) ||
		slices.Contains([]string{"syscall", "io/ioutil", "plugin", "log/syslog"}, path)
}

// check returns why l may not import imported, or "" when it may.
func (l layer) check(own, imported string) string {
	if rel, ok := moduleRel(imported); ok {
		switch {
		case matches("status/internal/...", rel) && !matches("status/tokenlist/...", own) && !matches("status/bitstring/...", own):
			return "status list resolution is private to status adapters"
		case rel == "internal/formatwire" && own != "abi" && own != "format/wasm":
			return "Format wire codec is private to ABI and wasm Format"
		case l.allow != nil && !matchesAny(l.allow, rel):
			return "module package not allowed"
		}

		return ""
	}
	if isStandard(imported) {
		if l.standard != nil && !slices.Contains(l.standard, imported) {
			return "standard package not allowed"
		}
		if matches("internal/usecase/...", own) && imported == "crypto/rand" {
			return "use cases receive generated identifiers from the Wallet"
		}
		if l.pure && impure(imported) || own == "key" && matches("net/...", imported) {
			return "standard package does I/O"
		}
		return ""
	}
	if l.thirdParty != nil && !slices.Contains(l.thirdParty, imported) {
		return "third-party package not allowed"
	}
	return ""
}

type listedPackage struct {
	ImportPath string
	Name       string
	Imports    []string
	Export     string
	Standard   bool
	Error      *struct{ Err string }
}

func goList(t *testing.T, env []string, args ...string) []listedPackage {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-e", "-tags=" + architectureTags}, args...)...)
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, stderr.String())
	}
	var packages []listedPackage
	for decoder := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listedPackage
		if err := decoder.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if p.Error != nil {
			t.Fatalf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		packages = append(packages, p)
	}
	return packages
}

// targets are the platforms the bindings build for; files behind a build
// constraint for one of them are checked too.
var targets = []string{"linux", "darwin", "windows", "android", "ios", "wasip1"}

func TestImportRules(t *testing.T) {
	for _, goos := range targets {
		t.Run(goos, func(t *testing.T) {
			env := targetEnv(t, goos)
			const fields = "-json=ImportPath,Name,Imports,Error"
			packages := goList(t, env, fields, "./...")
			if len(packages) == 0 {
				t.Fatal("go list found no packages")
			}
			for _, p := range packages {
				checkImports(t, p, false)
			}
			if architectureTags != "" && goos == "linux" {
				for _, p := range goList(t, env, "-tags="+architectureTags+",capi_test", fields, "./abi/capi") {
					checkImports(t, p, true)
				}
			}
		})
	}
}

func checkImports(t *testing.T, p listedPackage, capiTest bool) {
	t.Helper()
	rel, _ := moduleRel(p.ImportPath)
	l, _, ok := classify(rel)
	if !ok {
		t.Errorf("%s is in no layer; add it to the table in imports_test.go", p.ImportPath)
		return
	}
	for _, imported := range p.Imports {
		switch imported {
		case module + "/abi/abitest", module + "/abi/abitest/reftest":
			if !capiTest || rel != "abi/capi" || p.Name != "main" {
				t.Errorf("%s imports %s outside the C test host", p.ImportPath, imported)
			}
		case module + "/abi/reference":
			if architectureTags == "" || p.Name != "main" || (rel != "abi/capi" && rel != "abi/wasmapi/cmd/wallet") {
				t.Errorf("%s imports %s outside a candidate ABI composition root", p.ImportPath, imported)
			}
		default:
			if why := l.check(rel, imported); why != "" {
				t.Errorf("%s imports %s (%s), breaking rule %s", p.ImportPath, imported, why, l.rule)
			}
		}
	}
}

// TestNoInternalTypesInExportedAPI rejects internal types on the public surface.
func TestNoInternalTypesInExportedAPI(t *testing.T) {
	all := goList(t, nil, "-export", "-deps", "-json=ImportPath,Export,Standard,Error", "./...")
	exports := map[string]string{}
	for _, p := range all {
		exports[p.ImportPath] = p.Export
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok || file == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
	for _, p := range all {
		rel, ok := moduleRel(p.ImportPath)
		if !ok || isInternal(rel) {
			continue
		}
		pkg, err := imp.Import(p.ImportPath)
		if err != nil {
			t.Fatalf("import %s: %v", p.ImportPath, err)
		}
		for _, name := range pkg.Scope().Names() {
			if !token.IsExported(name) {
				continue
			}
			for _, leak := range exportedInternalTypes(pkg.Scope().Lookup(name)) {
				t.Errorf("%s.%s exposes %s from an internal package", p.ImportPath, name, leak)
			}
		}
	}
}

func isInternal(rel string) bool {
	return slices.Contains(strings.Split(rel, "/"), "internal")
}

// exportedInternalTypes lists the internal types obj's exported surface names:
// its type, and for a named type its exported fields and methods.
func exportedInternalTypes(obj types.Object) []string {
	w := walker{seen: map[types.Type]bool{}}
	w.walk(obj.Type())
	typeName, isType := obj.(*types.TypeName)
	named, isNamed := obj.Type().(*types.Named)
	if isType && !typeName.IsAlias() && isNamed {
		w.walk(named.Underlying())
		for param := range named.TypeParams().TypeParams() {
			w.walk(param.Constraint())
		}
		for method := range named.Methods() {
			if method.Exported() {
				w.walk(method.Type())
			}
		}
	}
	return w.leaks
}

type walker struct {
	seen  map[types.Type]bool
	leaks []string
}

func (w *walker) walk(t types.Type) {
	if t == nil || w.seen[t] {
		return
	}
	w.seen[t] = true
	switch t := t.(type) {
	case *types.Named:
		if pkg := t.Obj().Pkg(); pkg != nil {
			if rel, ok := moduleRel(pkg.Path()); ok && isInternal(rel) {
				w.leaks = append(w.leaks, pkg.Path()+"."+t.Obj().Name())
			} else if ok && !t.Obj().Exported() {
				// An exported func can return an unexported type whose
				// exported fields and methods callers still reach.
				w.walk(t.Underlying())
				for method := range t.Methods() {
					if method.Exported() {
						w.walk(method.Type())
					}
				}
			}
		}
		for arg := range t.TypeArgs().Types() {
			w.walk(arg)
		}
	case *types.Alias:
		w.walk(types.Unalias(t))
	case *types.Pointer:
		w.walk(t.Elem())
	case *types.Slice:
		w.walk(t.Elem())
	case *types.Array:
		w.walk(t.Elem())
	case *types.Chan:
		w.walk(t.Elem())
	case *types.Map:
		w.walk(t.Key())
		w.walk(t.Elem())
	case *types.Signature:
		w.walk(t.Params())
		w.walk(t.Results())
		for param := range t.TypeParams().TypeParams() {
			w.walk(param.Constraint())
		}
	case *types.Tuple:
		for v := range t.Variables() {
			w.walk(v.Type())
		}
	case *types.Struct:
		for field := range t.Fields() {
			if field.Exported() || field.Embedded() {
				w.walk(field.Type())
			}
		}
	case *types.Interface:
		for method := range t.Methods() {
			w.walk(method.Type())
		}
		for embedded := range t.EmbeddedTypes() {
			w.walk(embedded)
		}
	case *types.Union:
		for term := range t.Terms() {
			w.walk(term.Type())
		}
	case *types.TypeParam:
		w.walk(t.Constraint())
	}
}

func targetEnv(t *testing.T, goos string) []string {
	t.Helper()
	switch goos {
	case "wasip1":
		return []string{"GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0"}
	case "android":
		ndk := os.Getenv("ANDROID_NDK_HOME")
		if ndk == "" {
			compiler, err := toolchainExecutable(t, "aarch64-linux-android24-clang")
			if err != nil {
				missingToolchain(t, "Android NDK compiler from mise", err)
			}
			return []string{"GOOS=android", "GOARCH=arm64", "CGO_ENABLED=1", "CC=" + strconv.Quote(compiler)}
		}
		compilers, err := filepath.Glob(filepath.Join(ndk, "toolchains", "llvm", "prebuilt", "*", "bin", "aarch64-linux-android24-clang"))
		if err != nil {
			missingToolchain(t, "ANDROID_NDK_HOME", err)
		}
		if len(compilers) != 1 {
			missingToolchain(t, "ANDROID_NDK_HOME", fmt.Errorf("expected one Android arm64 C compiler, found %d", len(compilers)))
		}
		compiler, err := exec.LookPath(compilers[0])
		if err != nil {
			missingToolchain(t, "ANDROID_NDK_HOME", err)
		}
		return []string{"GOOS=android", "GOARCH=arm64", "CGO_ENABLED=1", "CC=" + strconv.Quote(compiler)}
	case "ios", "darwin", "windows":
		zig := os.Getenv("ZIG")
		if zig == "" {
			zig = "zig"
		}
		zig, err := toolchainExecutable(t, zig)
		if err != nil {
			missingToolchain(t, "Zig from mise or ZIG", err)
		}
		work := t.TempDir()
		quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
		target := map[string]string{"ios": "aarch64-ios", "darwin": "x86_64-macos", "windows": "x86_64-windows-gnu"}[goos]
		arch := "amd64"
		if goos == "ios" {
			arch = "arm64"
		}
		compilerArgs := " cc -target " + target
		if goos != "windows" {
			headers := filepath.Join(filepath.Dir(zig), "lib", "libc", "include", "any-darwin-any")
			if _, err := os.Stat(headers); err != nil {
				missingToolchain(t, "Zig from mise or ZIG", err)
			}
			compilerArgs += " -isystem " + quote(headers)
		}
		// Zig's compiler identification probe (-### -x c -c -) can create -.o in its working directory.
		program := fmt.Sprintf("#!/bin/sh\nfor arg do\n  if [ \"$arg\" = - ]; then\n    cd %s || exit\n    break\n  fi\ndone\nexec %s%s \"$@\"\n", quote(work), quote(zig), compilerArgs)
		compiler := filepath.Join(work, "cc")
		if err := os.WriteFile(compiler, []byte(program), 0o700); err != nil {
			t.Fatal(err)
		}
		return []string{"GOOS=" + goos, "GOARCH=" + arch, "CGO_ENABLED=1", "CC=" + strconv.Quote(compiler)}
	default:
		return []string{"GOOS=" + goos, "GOARCH=amd64", "CGO_ENABLED=1"}
	}
}

// toolchainExecutable resolves the compiler for cross-target CGO, where
// Zig and the NDK wrapper also need paths relative to their installations.
func toolchainExecutable(t *testing.T, name string) (string, error) {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	compiler, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	misePath, err := exec.LookPath("mise")
	if err != nil {
		return compiler, nil
	}
	mise, err := filepath.EvalSymlinks(misePath)
	if err != nil || compiler != mise {
		return compiler, nil
	}
	resolved, err := exec.CommandContext(t.Context(), mise, "which", filepath.Base(path)).Output()
	if err != nil {
		return "", fmt.Errorf("resolve %s from mise: %w", name, err)
	}
	return filepath.EvalSymlinks(strings.TrimSpace(string(resolved)))
}

func missingToolchain(t *testing.T, variable string, err error) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("set %s for target verification: %v", variable, err)
	}
	t.Skipf("set %s for target verification: %v", variable, err)
}

func TestIOSToolchainLeavesWorkDirClean(t *testing.T) {
	env := targetEnv(t, "ios")
	var compiler string
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "CC="); ok {
			var err error
			compiler, err = strconv.Unquote(value)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	work := t.TempDir()
	cmd := exec.CommandContext(t.Context(), compiler, "-###", "-x", "c", "-c", "-")
	cmd.Dir = work
	cmd.Env = append(os.Environ(), env...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("C compiler stdin probe: %v\n%s", err, output)
	}
	files, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("C compiler left files in its caller's working directory: %v", files)
	}
}
