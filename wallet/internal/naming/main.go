// Command naming checks the wallet naming norm.
// Syntax cannot establish transitive effects, unknown calls or spec meaning (norm.md, "What the naming command reports and cannot see").
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Classes: hit breaks a rule; restricted needs a reviewer's call; permitted matched
// an exception by signature; info lists exported leading words outside the lexicon.
type finding struct {
	pos               token.Position
	class, rule, name string
	msg               string
}

var (
	bannedVerbs = words("do run handle process perform execute manage prepare make init initialize setup ensure obtain retrieve")
	agentNouns  = words("doer runner handler processor performer executor manager preparer maker initializer")
	nounSuffix  = words("manager helper helpers util utils data info handler processor impl wrapper")
	badPackages = words("util utils common misc api types interfaces helper helpers model models base testhelper")
	predicates  = words("is has can should contains equal match matches")
	lexicon     = words("new open close create begin read write get set add del delete remove release lookup load store put find " +
		"contains has is can equal match parse decode encode unmarshal marshal format string append verify validate check sign " +
		"generate resolve fetch send accept receive import present attest authenticate approve decline select pick defer complete " +
		"fail resume restore refresh bind request with canonicalize hash sum clone cut join split sort compare trim test list should")
	// Initialisms spelled in the wrong case, as CamelCase words (CodeReviewComments#initialisms).
	wrongInitialism = words("Id Url Uri Uris Http Https Json Jwt Jwk Jwks Jws Jose Cose Did Crl San Sans Dns Tls Ecdsa Eddsa Rsa " +
		"Rdfc Vc Vp Vci Ldp Haip Dcql Api Abi Ttl Oid Xml Html Sql Ip Tcp Udp Pem Der Asn Cbor Dpop Par Uuid Sha")
	errorSuffix = regexp.MustCompile(`(Failed|Error)$`)
)

// spelling is the initialism as its specification writes it.
func spelling(w string) string {
	if s, ok := map[string]string{"Eddsa": "EdDSA", "Dpop": "DPoP", "Sans": "SANs", "Uris": "URIs", "Jwks": "JWKS"}[w]; ok {
		return s
	}
	return strings.ToUpper(w)
}

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// split splits an identifier into CamelCase words, keeping initialism runs whole
// ("parseDIDURL" → parse DIDURL, "TLSServer" → TLS Server) and plural initialisms ("SANs").
func split(name string) []string {
	rs := []rune(name)
	var out []string
	start := 0
	for i := 1; i < len(rs); i++ {
		prev, cur := rs[i-1], rs[i]
		var next rune
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		plural := next == 's' && (i+2 == len(rs) || !unicode.IsLower(rs[i+2]))
		if unicode.IsLower(prev) && unicode.IsUpper(cur) ||
			unicode.IsDigit(prev) != unicode.IsDigit(cur) ||
			unicode.IsUpper(prev) && unicode.IsUpper(cur) && unicode.IsLower(next) && !plural {
			out = append(out, string(rs[start:i]))
			start = i
		}
	}
	return append(out, string(rs[start:]))
}

type scanner struct {
	fset       *token.FileSet
	pkg        string
	path       string
	stutter    bool
	findings   []finding
	receivers  map[string]map[string]token.Position
	contexts   map[string]bool
	states     map[string]bool
	interfaces map[string]*ast.InterfaceType
}

var properties = map[string]bool{
	"credential.CheckDIDMethodAllowed": true,
	"credential.CheckUsable":           true, "credential.checkStatusUsable": true, "presentation.checkCombinationAnswered": true,
	"dataintegrity.checkNothingDropped": true, "dataintegrity.checkBlankNodeBounds": true,
	"soft.checkPublicMatchesPrivate": true,
	"x509chain.checkNotRevoked":      true, "x509chain.checkCertNotRevoked": true,
	"fedchain.checkPathLengthAllowed": true, "fedchain.checkEntityTypeAllowed": true,
	"fedchain.checkNoNull": true, "fedchain.checkActive": true, "fedchain.checkSubordinateClaimsAllowed": true,
	"issuance.checkIssuedFits": true, "issuance.checkDatasetShared": true, "issuance.checkFieldsFitState": true,
}

type reviewedName struct{ rule, path, name string }

var reviewedPorts = map[reviewedName]bool{
	{rule: "noun-suffix", path: "abi", name: "opWirepresentationRequest.TransactionData"}:   true,
	{rule: "noun-suffix", path: "abi", name: "opWirepresentationSelection.TransactionData"}: true,
	{rule: "noun-suffix", path: "abi", name: "opWirepresentationView.TransactionData"}:      true,

	{rule: "single-method-interface", path: ".", name: "RootsOfTrust"}:                       true,
	{rule: "single-method-interface", path: "format/sdjwtvc", name: "TypeMetadata"}:          true,
	{rule: "get-keyed", path: ".", name: "Repository.Get"}:                                   true,
	{rule: "get-keyed", path: "storage/mem", name: "Repository.Get"}:                         true,
	{rule: "get-keyed", path: "storage/bolt", name: "Repository.Get"}:                        true,
	{rule: "get-keyed", path: ".", name: "Credentials.Get"}:                                  true,
	{rule: "get-keyed", path: "abi", name: "repositoryProxy.Get"}:                            true,
	{rule: "predicate-shape", path: "abi", name: "logProxy.Enabled"}:                         true,
	{rule: "noun-suffix", path: "internal/formatwire", name: "PresentInput.TransactionData"}: true,
	{rule: "noun-suffix", path: "internal/formatwire", name: "TransactionData"}:              true,
	{rule: "unlisted-leading-word", path: "internal/dataintegrity", name: "Expand"}:          true,
}

func (c *scanner) add(pos token.Pos, class, rule, name, msg string) {
	if class == "restricted" && properties[c.pkg+"."+name] ||
		(class == "hit" || class == "restricted" || class == "info" && rule == "unlisted-leading-word") && reviewedPorts[reviewedName{rule: rule, path: c.path, name: name}] {
		class = "permitted"
	}
	c.findings = append(c.findings, finding{c.fset.Position(pos), class, rule, name, msg})
}

func (c *scanner) indexDeclarations(f *ast.File) {
	if c.interfaces == nil {
		c.interfaces = map[string]*ast.InterfaceType{}
	}
	if c.contexts == nil {
		c.contexts = map[string]bool{}
	}
	if c.states == nil {
		c.states = map[string]bool{}
	}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		enum := ""
		for _, spec := range g.Specs {
			switch spec := spec.(type) {
			case *ast.TypeSpec:
				if it, ok := spec.Type.(*ast.InterfaceType); ok && !spec.Assign.IsValid() && spec.TypeParams == nil {
					c.interfaces[spec.Name.Name] = it
				}
				if st, ok := spec.Type.(*ast.StructType); ok {
					for _, field := range st.Fields.List {
						if expr(field.Type) == "context.Context" {
							c.contexts[spec.Name.Name] = true
						}
					}
				}
			case *ast.ValueSpec:
				if spec.Type != nil {
					enum = expr(spec.Type)
				}
				if g.Tok == token.CONST && (enum == "State" || enum == "Outcome") {
					for _, n := range spec.Names {
						c.states[n.Name] = true
					}
				}
			}
		}
	}
}

func (c *scanner) inspectFile(f *ast.File) {
	c.indexDeclarations(f)
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			c.inspectFuncDecl(d)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					c.inspectTypeSpec(s)
				case *ast.ValueSpec:
					c.inspectValueSpec(d.Tok, s)
				}
			}
		}
	}
}

func (c *scanner) inspectEnumConstants(files []*ast.File, exports map[string]string) {
	info := &types.Info{Defs: make(map[*ast.Ident]types.Object)}
	config := types.Config{
		Importer: importer.ForCompiler(c.fset, "gc", func(path string) (io.ReadCloser, error) {
			return os.Open(exports[path])
		}),
		// Compilation gates report type errors; incomplete snippets still get syntax checks.
		Error: func(error) {},
	}
	pkg, _ := config.Check(c.pkg, c.fset, files, info) //nolint:errcheck // Continue checking constants available in partial type information.
	for id, obj := range info.Defs {
		constant, ok := obj.(*types.Const)
		if !ok || !constant.Exported() || constant.Parent() != pkg.Scope() {
			continue
		}
		named, ok := types.Unalias(constant.Type()).(*types.Named)
		if !ok || named.Obj().Pkg() != pkg {
			continue
		}
		prefix := named.Obj().Name()
		suffix, prefixed := strings.CutPrefix(id.Name, prefix)
		first, _ := utf8.DecodeRuneInString(suffix)
		if !prefixed || !unicode.IsUpper(first) && !unicode.IsDigit(first) {
			c.add(id.Pos(), "hit", "enum-prefix", id.Name, "const: prefix with "+prefix+" and a value name")
		}
	}
}

func (c *scanner) inspectName(pos token.Pos, name, kind string) {
	if strings.HasPrefix(name, "_") && name != "_" {
		c.add(pos, "hit", "underscore", name, kind+": unexported is a lower-case first letter, not a _ prefix")
	}
	ws := split(strings.TrimLeft(name, "_"))
	if len(ws) == 0 || ws[0] == "" {
		return
	}
	for _, w := range ws {
		if wrongInitialism[w] {
			c.add(pos, "hit", "initialism", name, fmt.Sprintf("%s: write %q as %s", kind, w, spelling(w)))
		}
	}
	last := strings.ToLower(ws[len(ws)-1])
	exception := c.pkg == "presentation" && (name == "TransactionData" || name == "SourceVerifierInfo") || c.pkg == "dataintegrity" && name == "hashData"
	if len(ws) > 1 && nounSuffix[last] && exception {
		c.add(pos, "permitted", "spec-term", name, kind+": specification term")
	}
	if len(ws) > 1 && nounSuffix[last] && !exception {
		qualified := name
		if owner, ok := strings.CutPrefix(kind, "field of "); ok {
			qualified = owner + "." + name
		}
		c.add(pos, "hit", "noun-suffix", qualified, kind+": suffix "+ws[len(ws)-1]+" names no responsibility")
	}
	if c.stutter && (kind == "type" || kind == "func" || kind == "var" || kind == "const") && ast.IsExported(name) && len(name) > len(c.pkg) && strings.HasPrefix(strings.ToLower(name), c.pkg) {
		c.add(pos, "hit", "stutter", name, kind+": repeats the package name "+c.pkg)
	}
}

// inspectCallable inspects a function, method or interface method name against its signature.
func (c *scanner) inspectCallable(pos token.Pos, name, kind string, ft *ast.FuncType, receiver string) {
	isMethod := receiver != ""
	c.inspectName(pos, name, kind)
	ws := split(name)
	first := strings.ToLower(ws[0])
	params := fieldTypes(ft.Params)
	results := fieldTypes(ft.Results)
	switch {
	case name == "init" && !isMethod:
	case name == "Do" && contains(params, "*http.Request"):
		c.add(pos, "permitted", "banned-verb", name, kind+": Do with a *http.Request keeps http.Client.Do's meaning")
	case name == "Do" && isMethod && len(params) == 1 && params[0] == "func()":
		c.add(pos, "permitted", "banned-verb", name, kind+": Do(f func()) keeps sync.Once.Do's meaning")
	case name == "Handle" && isMethod && contains(params, "slog.Record"):
		c.add(pos, "permitted", "banned-verb", name, kind+": implements slog.Handler.Handle")
	case name == "Run" && isMethod && len(params) == 2 && params[0] == "string" && strings.HasPrefix(params[1], "func("):
		c.add(pos, "permitted", "banned-verb", name, kind+": Run(name, f) keeps testing.T.Run's meaning")
	case bannedVerbs[first]:
		c.add(pos, "hit", "banned-verb", name, kind+": leading verb "+ws[0]+" says that something happens, not what happens to the data")
	case first == "check" && len(ws) == 1:
		c.add(pos, "hit", "banned-verb", name, kind+": bare Check; name the property (x509.Certificate.CheckSignatureFrom)")
	case first == "check":
		c.add(pos, "restricted", "check-property", name, kind+": allowed only if "+strings.Join(ws[1:], "")+" names a property that holds, not an object")
	case first == "get" && len(ws) > 1 && isMethod && len(params) == 0:
		c.add(pos, "hit", "getter-get", name, kind+": getter with Get prefix; use "+strings.Join(ws[1:], ""))
	case first == "get":
		qualified := name
		if isMethod {
			qualified = receiver + "." + name
		}
		c.add(pos, "restricted", "get-keyed", qualified, kind+": Get must be a keyed read of local state, never a network round trip")
	}
	if (first == "validate" || first == "check") && (len(results) != 1 || results[0] != "error") {
		c.add(pos, "hit", "verb-contract", name, kind+": Validate and Check<Property> return error")
	}
	if first == "verify" && !(len(results) > 0 && (results[len(results)-1] == "error" || len(results) == 1 && results[0] == "bool")) {
		c.add(pos, "hit", "verb-contract", name, kind+": Verify exposes refusal as error or bool")
	}
	if first == "parse" && (len(results) == 0 || len(results) == 1 && results[0] == "error") {
		c.add(pos, "hit", "verb-contract", name, kind+": Parse returns a typed value")
	}
	if first == "set" && contains(results, "error") {
		c.add(pos, "hit", "verb-contract", name, kind+": Set assigns in memory without an error result; storage uses Put")
	}
	if first == "fetch" && !contains(params, "context.Context") && !c.contexts[strings.TrimPrefix(kind, "method ")] {
		c.add(pos, "hit", "verb-contract", name, kind+": Fetch crosses the network and takes context.Context")
	}
	if first == "lookup" && !contains(results, "bool") && !contains(results, "error") && len(results) != 1 {
		c.add(pos, "hit", "verb-contract", name, kind+": Lookup must expose absence")
	}
	boolOnly := len(results) == 1 && results[0] == "bool"
	if predicates[first] && !boolOnly && !(c.pkg == "presentation" && name == "Match" && len(results) == 1 && results[0] == "Matches") && !(isMethod && len(params) == 0 && name == "Matches") {
		c.add(pos, "hit", "predicate-shape", name, kind+": predicate-shaped name returns "+strings.Join(results, ", ")+", not bool")
	}
	if boolOnly && !predicates[first] {
		qualified := name
		if isMethod {
			qualified = receiver + "." + name
		}
		c.add(pos, "hit", "predicate-shape", qualified, kind+": returns bool; start with Is, Has, Can, Contains, Equal or Match")
	}
	if ast.IsExported(name) && !lexicon[first] && !bannedVerbs[first] {
		c.add(pos, "info", "unlisted-leading-word", name, kind+": "+ws[0]+" is not a lexicon verb; fine only for a noun naming a side-effect-free result")
	}
}

func (c *scanner) inspectFuncDecl(d *ast.FuncDecl) {
	kind := "func"
	receiver := ""
	if d.Recv != nil && len(d.Recv.List) == 1 {
		kind = "method"
		r := d.Recv.List[0]
		typ := strings.TrimPrefix(expr(r.Type), "*")
		if i := strings.Index(typ, "["); i >= 0 {
			typ = typ[:i]
		}
		kind = "method " + typ
		receiver = typ
		if len(r.Names) == 1 {
			rn := r.Names[0].Name
			if rn == "this" || rn == "self" || rn == "me" {
				c.add(r.Pos(), "hit", "receiver-name", d.Name.Name, "receiver "+rn+" (CodeReviewComments#receiver-names)")
			}
			if c.receivers == nil {
				c.receivers = map[string]map[string]token.Position{}
			}
			if c.receivers[typ] == nil {
				c.receivers[typ] = map[string]token.Position{}
			}
			c.receivers[typ][rn] = c.fset.Position(r.Pos())
		}
	}
	c.inspectCallable(d.Name.Pos(), d.Name.Name, kind, d.Type, receiver)
	c.inspectEffects(d)
}

func (c *scanner) inspectEffects(d *ast.FuncDecl) {
	first := strings.ToLower(split(d.Name.Name)[0])
	pure := words("new restore get lookup list find parse decode encode unmarshal marshal string format append canonicalize with verify validate check is has can should contains equal match hash sum clone cut join split accept select approve decline pick")
	if !pure[first] || d.Body == nil {
		return
	}
	ast.Inspect(d.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		target := expr(call.Fun)
		inspectEffects := words("http.Get http.Post http.Head http.DefaultClient.Do httpfetch.Do net.Dial net.DialTimeout os.WriteFile os.Remove os.RemoveAll os.Rename os.Create os.OpenFile")
		if inspectEffects[target] {
			c.add(call.Pos(), "hit", "verb-contract", d.Name.Name, "pure/local verb calls effect operation "+target)
		}
		return true
	})
}

func (c *scanner) inspectTypeSpec(s *ast.TypeSpec) {
	name := s.Name.Name
	c.inspectName(s.Name.Pos(), name, "type")
	if ast.IsExported(name) && len(split(name)) == 1 &&
		(words("Public Private Disclosable Valid Invalid Ready Unknown Pending")[name] || strings.HasSuffix(name, "ed") || strings.HasSuffix(name, "able") || strings.HasSuffix(name, "ible")) && !words("Seed Feed Bed Speed")[name] {
		variant := c.states["State"+name] || c.states["Outcome"+name]
		if c.pkg == "presentation" && name == "Presented" {
			variant = c.states["OutcomeDelivered"]
		}
		if variant {
			c.add(s.Name.Pos(), "permitted", "type-noun", name, "type: names an enumerated state/outcome")
		} else {
			c.add(s.Name.Pos(), "hit", "type-noun", name, "type: a lone adjective or participle needs a noun unless it names an enumerated state/outcome")
		}
	}
	ws := split(name)
	last := strings.ToLower(ws[len(ws)-1])
	if agentNouns[last] {
		c.add(s.Name.Pos(), "hit", "banned-verb", name, "type: agent noun of a banned verb")
	}
	if last == "checker" {
		c.add(s.Name.Pos(), "restricted", "check-property", name, "type: Scanner inherits the Check restriction; name what it decides")
	}
	switch t := s.Type.(type) {
	case *ast.FuncType:
		if !strings.HasSuffix(name, "Func") {
			c.add(s.Name.Pos(), "hit", "func-type-name", name, "func type: end the name in Func (http.HandlerFunc, bufio.SplitFunc)")
		}
	case *ast.StructType:
		for _, f := range t.Fields.List {
			for _, n := range f.Names {
				c.inspectName(n.Pos(), n.Name, "field of "+name)
			}
		}
	case *ast.InterfaceType:
		for _, m := range t.Methods.List {
			ft, ok := m.Type.(*ast.FuncType)
			if !ok || len(m.Names) == 0 {
				continue
			}
			c.inspectCallable(m.Names[0].Pos(), m.Names[0].Name, "interface "+name+" method", ft, name)
		}
		methods := map[string]bool{}
		// Unresolved embeds may add methods; imported-only single-method interfaces cannot be classified.
		if c.collectInterfaceMethods(t, methods, map[ast.Expr]bool{}) == 0 && len(methods) == 1 {
			for method := range methods {
				m := strings.ToLower(method)
				n := strings.ToLower(name)
				if !strings.Contains(n, m) || !(strings.HasSuffix(n, "er") || strings.HasSuffix(n, "or")) {
					c.add(s.Name.Pos(), "hit", "single-method-interface", name, "interface: one method "+method+"; name it method+er (io.Reader, crypto.Decrypter)")
				}
			}
		}
	}
}

func (c *scanner) collectInterfaceMethods(t ast.Expr, methods map[string]bool, seen map[ast.Expr]bool) int {
	if seen[t] {
		return 0
	}
	seen[t] = true
	switch t := t.(type) {
	case *ast.Ident:
		if it := c.interfaces[t.Name]; it != nil {
			return c.collectInterfaceMethods(it, methods, seen)
		}
	case *ast.InterfaceType:
		unresolved := 0
		for _, field := range t.Methods.List {
			if _, ok := field.Type.(*ast.FuncType); ok && len(field.Names) > 0 {
				for _, name := range field.Names {
					methods[name.Name] = true
				}
			} else {
				unresolved += c.collectInterfaceMethods(field.Type, methods, seen)
			}
		}
		return unresolved
	}
	return 1
}

func (c *scanner) inspectValueSpec(tok token.Token, s *ast.ValueSpec) {
	kind := strings.ToLower(tok.String())
	for i, n := range s.Names {
		if n.Name == "_" {
			continue
		}
		c.inspectName(n.Pos(), n.Name, kind)
		if i >= len(s.Values) {
			continue
		}
		call, ok := s.Values[i].(*ast.CallExpr)
		if !ok {
			continue
		}
		if fn := expr(call.Fun); fn == "errors.New" || fn == "fmt.Errorf" {
			if !strings.HasPrefix(n.Name, "Err") && !strings.HasPrefix(n.Name, "err") {
				c.add(n.Pos(), "hit", "error-name", n.Name, "error variable: prefix Err (os.ErrNotExist, sql.ErrNoRows)")
			}
			if errorSuffix.MatchString(n.Name) {
				c.add(n.Pos(), "hit", "error-name", n.Name, "error variable: name the condition, drop Failed/Error (rsa.ErrVerification, strconv.ErrSyntax)")
			}
		}
	}
}

func fieldTypes(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		n := max(1, len(f.Names))
		for range n {
			out = append(out, expr(f.Type))
		}
	}
	return out
}

func expr(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return "*" + expr(e.X)
	case *ast.SelectorExpr:
		return expr(e.X) + "." + e.Sel.Name
	case *ast.ArrayType:
		return "[]" + expr(e.Elt)
	case *ast.MapType:
		return "map[" + expr(e.Key) + "]" + expr(e.Value)
	case *ast.FuncType:
		return "func(" + strings.Join(fieldTypes(e.Params), ", ") + ")"
	case *ast.IndexExpr:
		return expr(e.X) + "[" + expr(e.Index) + "]"
	case *ast.Ellipsis:
		return "..." + expr(e.Elt)
	case *ast.InterfaceType:
		return "interface{}"
	}
	return fmt.Sprintf("%T", e)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func (c *scanner) inspectPackageName(pos token.Pos, name string) {
	if badPackages[name] || strings.Contains(name, "util") || strings.Contains(name, "helper") {
		c.add(pos, "hit", "package-name", name, "package: uninformative name (CodeReviewComments#package-names)")
	}
	if strings.ContainsAny(name, "_") || strings.ToLower(name) != name {
		c.add(pos, "hit", "package-name", name, "package: lower case, no underscores")
	}
}

func (c *scanner) inspectReceiverConsistency() {
	for typ, names := range c.receivers {
		if len(names) > 1 {
			var ns []string
			var pos token.Position
			for n, p := range names {
				ns = append(ns, n)
				pos = p
			}
			sort.Strings(ns)
			c.findings = append(c.findings, finding{pos, "hit", "receiver-name", typ, "receiver names differ: " + strings.Join(ns, ", ")})
		}
	}
}

// inspectDesignBlocks inspects each Go block as an independent package.
func inspectDesignBlocks(path string, c *scanner) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "```go" {
			continue
		}
		start := i + 1
		for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "```"; i++ {
		}
		// Blank lines keep design line numbers in the reported positions.
		src := "package design;" + strings.Repeat("\n", start) + strings.Join(lines[start:i], "\n")
		f, err := parser.ParseFile(c.fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if f != nil {
			c.interfaces = nil
			c.inspectFile(f)
		}
	}
}

func main() {
	root := flag.String("root", ".", "module root the package directories are relative to")
	design := flag.String("design", "", "optional design document whose ```go blocks are also checked")
	flag.Parse()
	absolute, err := filepath.Abs(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	*root = absolute
	all := &scanner{fset: token.NewFileSet()}

	exports := map[string]string{}
	dirs := flag.Args()
	discover := len(dirs) == 0
	{
		cmd := exec.Command("go", "list", "-e", "-export", "-deps", "-json", "./...")
		cmd.Dir = *root
		output, err := cmd.CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "go list: %v\n%s", err, output)
			os.Exit(2)
		}
		dec := json.NewDecoder(bytes.NewReader(output))
		for dec.More() {
			var pkg struct {
				Dir                string
				ImportPath, Export string
				DepOnly            bool
			}
			if err := dec.Decode(&pkg); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			exports[pkg.ImportPath] = pkg.Export
			if !discover || pkg.DepOnly {
				continue
			}
			dir, err := filepath.Rel(*root, pkg.Dir)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			dirs = append(dirs, dir)
		}
	}
	for _, dir := range dirs {
		c := &scanner{fset: all.fset, stutter: true, path: filepath.ToSlash(filepath.Clean(dir))}
		files, err := filepath.Glob(filepath.Join(*root, dir, "*.go"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Printf("package: %s\n", dir)
		var parsed []*ast.File
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(c.fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			if c.pkg == "" {
				c.pkg = f.Name.Name
				c.inspectPackageName(f.Name.Pos(), f.Name.Name)
			}
			c.indexDeclarations(f)
			parsed = append(parsed, f)
		}
		for _, f := range parsed {
			c.inspectFile(f)
		}
		c.inspectEnumConstants(parsed, exports)
		c.inspectReceiverConsistency()
		all.findings = append(all.findings, c.findings...)
	}

	if *design != "" {
		inspectDesignBlocks(*design, all)
	}
	sort.SliceStable(all.findings, func(i, j int) bool {
		a, b := all.findings[i], all.findings[j]
		if a.class != b.class {
			return order(a.class) < order(b.class)
		}
		if a.pos.Filename != b.pos.Filename {
			return a.pos.Filename < b.pos.Filename
		}
		return a.pos.Line < b.pos.Line
	})
	counts := map[string]int{}
	for _, f := range all.findings {
		counts[f.class]++
		inspectFile := f.pos.Filename
		if rel, err := filepath.Rel(*root, inspectFile); err == nil && !strings.HasPrefix(rel, "..") {
			inspectFile = rel
		}
		fmt.Printf("%s:%d: %s: %s: %s: %s\n", inspectFile, f.pos.Line, f.class, f.rule, f.name, f.msg)
	}
	fmt.Printf("summary: hit=%d restricted=%d permitted=%d info=%d\n", counts["hit"], counts["restricted"], counts["permitted"], counts["info"])
	if counts["hit"] > 0 || counts["restricted"] > 0 {
		os.Exit(1)
	}
}

func order(class string) int {
	return map[string]int{"hit": 0, "restricted": 1, "permitted": 2, "info": 3}[class]
}
