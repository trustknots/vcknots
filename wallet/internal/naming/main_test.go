package main

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedPortNames(t *testing.T) {
	for _, tc := range []struct {
		name, path, pkg, source, wantRule string
	}{
		{"Repository.Get", ".", "wallet", "type Repository interface { Get(id string) (string, error); Put(id string) error }", ""},
		{"mem.Repository.Get", "storage/mem", "mem", "type Repository struct{}; func (r Repository) Get(id string) (string, error) { return id, nil }", ""},
		{"bolt.Repository.Get", "storage/bolt", "bolt", "type Repository struct{}; func (r Repository) Get(id string) (string, error) { return id, nil }", ""},
		{"Credentials.Get", ".", "wallet", "type Credentials struct{}; func (c Credentials) Get(id string) (string, error) { return id, nil }", ""},
		{"repositoryProxy.Get", "abi", "abi", "type repositoryProxy struct{}; func (r repositoryProxy) Get(id string) (string, error) { return id, nil }", ""},
		{"RootsOfTrust", ".", "wallet", "type RootsOfTrust interface { Roots(purpose int) []string }", ""},
		{"TypeMetadata", "format/sdjwtvc", "sdjwtvc", "import \"context\"; type TypeMetadata interface { Fetch(ctx context.Context, uri string) ([]byte, error) }", ""},
		{"same name, other path", "format/other", "sdjwtvc", "import \"context\"; type TypeMetadata interface { Fetch(ctx context.Context, uri string) ([]byte, error) }", "single-method-interface"},
		{"other noun, same path", "format/sdjwtvc", "sdjwtvc", "import \"context\"; type Documents interface { Fetch(ctx context.Context, uri string) ([]byte, error) }", "single-method-interface"},
		{"same name, other rule", ".", "wallet", "func RootsOfTrust() bool { return true }", "predicate-shape"},
		{"other receiver Get", ".", "wallet", "type Documents struct{}; func (d Documents) Get(id string) (string, error) { return id, nil }", "get-keyed"},
		{"other bolt receiver Get", "storage/bolt", "bolt", "type Documents struct{}; func (d Documents) Get(id string) (string, error) { return id, nil }", "get-keyed"},
		{"other abi receiver Get", "abi", "abi", "type documentsProxy struct{}; func (d documentsProxy) Get(id string) (string, error) { return id, nil }", "get-keyed"},
		{"legacy Repository.Get", "legacy", "wallet", "type Repository struct{}; func (r Repository) Get(id string) (string, error) { return id, nil }", "get-keyed"},
		{"free Get in mem", "storage/mem", "mem", "func Get(id string) (string, error) { return id, nil }", "get-keyed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &scanner{fset: token.NewFileSet(), pkg: tc.pkg, path: tc.path, stutter: true}
			f, err := parser.ParseFile(c.fset, "ports.go", "package "+tc.pkg+"; "+tc.source, 0)
			if err != nil {
				t.Fatal(err)
			}
			c.inspectFile(f)
			var failures []finding
			for _, finding := range c.findings {
				if finding.class == "hit" || finding.class == "restricted" {
					failures = append(failures, finding)
				}
			}
			if tc.wantRule == "" && len(failures) != 0 || tc.wantRule != "" && (len(failures) != 1 || failures[0].rule != tc.wantRule) {
				t.Fatalf("findings = %+v, want rule %q", failures, tc.wantRule)
			}
		})
	}
}

func TestReviewedVerbNames(t *testing.T) {
	for _, tc := range []struct {
		name, path, wantClass string
	}{
		{"Expand", "internal/dataintegrity", "permitted"},
		{"ExpandDocument", "internal/dataintegrity", "info"},
		{"Expand", "internal/other", "info"},
	} {
		t.Run(tc.path+"/"+tc.name, func(t *testing.T) {
			c := &scanner{fset: token.NewFileSet(), pkg: "dataintegrity", path: tc.path, stutter: true}
			f, err := parser.ParseFile(c.fset, "verbs.go", "package dataintegrity; func "+tc.name+"() {}", 0)
			if err != nil {
				t.Fatal(err)
			}
			c.inspectFile(f)
			if len(c.findings) != 1 || c.findings[0].rule != "unlisted-leading-word" || c.findings[0].class != tc.wantClass || c.findings[0].name != tc.name {
				t.Fatalf("findings = %+v, want unlisted-leading-word %s for %s", c.findings, tc.wantClass, tc.name)
			}
		})
	}
}

func TestNamingCommand(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "naming")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	root := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module github.com/trustknots/vcknots/wallet\n\ngo 1.27.3\n")
	write("legacy/old.go", "package legacy\nfunc Parse(s string) string { return s }\n")
	write("example/example.go", "package example\nimport _ \"github.com/trustknots/vcknots/wallet/legacy\"\nfunc Parse(s string) string { return s }\n")
	write("brandnew/deep/ports.go", "package deep\ntype VerifierAuthenticator interface { Prefix() string; Authenticate() error }\ntype Level uint8\n")
	write("design.md", "```go\ntype T struct{}\nfunc (t T) Value() int { return 1 }\n```\n")
	for _, tc := range []struct {
		name, source, want string
	}{
		{"clean", "func Parse(s string) string { return s }", "summary: hit=0 restricted=0"},
		{"new package", "func Handle() {}", "hit: banned-verb: Handle"},
		{"predicate", "func Ready() bool { return true }", "hit: predicate-shape: Ready"},
		{"bare predicate", "func Has() string { return \"value\" }", "hit: predicate-shape: Has"},
		{"false predicate", "func IsReady() error { return nil }", "hit: predicate-shape: IsReady"},
		{"network parse", "import \"net/http\"\nfunc Parse() { http.Get(\"https://example.org\") }", "hit: verb-contract: Parse"},
		{"local fetch", "func Fetch() string { return \"local\" }", "hit: verb-contract: Fetch"},
		{"void parse", "func Parse(s string) {}", "hit: verb-contract: Parse"},
		{"void validation", "func Validate() {}", "hit: verb-contract: Validate"},
		{"void verification", "func Verify() {}", "hit: verb-contract: Verify"},
		{"direct write", "import \"os\"\nfunc Parse(s string) string { os.WriteFile(s, nil, 0600); return s }", "hit: verb-contract: Parse"},
		{"storage set", "func Set() error { return nil }", "hit: verb-contract: Set"},
		{"new property", "func CheckDocument() error { return nil }", "restricted: check-property: CheckDocument"},
		{"adjective", "type Public struct{}", "hit: type-noun: Public"},
		{"new participle", "type Encrypted struct{}", "hit: type-noun: Encrypted"},
		{"unrelated participle", "type Completed struct{}", "hit: type-noun: Completed"},
		{"boolean enum", "type Flag bool\nconst On Flag = true", "hit: enum-prefix: On"},
		{"float enum", "type Ratio float64\nconst Half Ratio = 0.5", "hit: enum-prefix: Half"},
		{"prefix word boundary", "type State int\nconst Statement State = 1", "hit: enum-prefix: Statement"},
		{"use word boundary", "type Use int\nconst User Use = 1", "hit: enum-prefix: User"},
		{"digit suffix", "type Color int\nconst Color1 Color = 1", "summary: hit=0 restricted=0"},
		{"local constant", "type Color int\nfunc ColorValue() int { const Red Color = 1; return int(Red) }", "summary: hit=0 restricted=0"},
		{"foreign underlying type", "import \"time\"\ntype Wait time.Duration\nconst Short Wait = 1", "hit: enum-prefix: Short"},
		{"cross-file enum", "const Low Level = 1", "hit: enum-prefix: Low"},
		{"unsigned enum", "type Color uint8\nconst Red Color = 1", "hit: enum-prefix: Red"},
		{"integer enum", "type Color int\nconst Red Color = iota", "hit: enum-prefix: Red"},
		{"inherited enum", "type Color int\nconst (ColorRed Color = iota; Blue)", "hit: enum-prefix: Blue"},
		{"string enum", "type Color string\nconst Red Color = \"red\"", "hit: enum-prefix: Red"},
		{"inferred enum", "type Color int\nconst ColorRed Color = 1; const Red = ColorRed", "hit: enum-prefix: Red"},
		{"converted enum", "type Color int\nconst Red = Color(1)", "hit: enum-prefix: Red"},
		{"alias enum", "type Color int; type Hue = Color\nconst Red Hue = 1", "hit: enum-prefix: Red"},
		{"prefixed enum", "type Color int\nconst ColorRed Color = 1", "summary: hit=0 restricted=0"},
		{"private enum", "type Color int\nconst red Color = 1", "summary: hit=0 restricted=0"},
		{"untyped constant", "const Red = 1", "summary: hit=0 restricted=0"},
		{"builtin constant", "const Red int = 1", "summary: hit=0 restricted=0"},
		{"foreign named type", "import \"time\"\nconst DefaultTimeout time.Duration = time.Second", "summary: hit=0 restricted=0"},
		{"state variant", "type State int\nconst StateCompleted State = 1\ntype Completed struct{}", "summary: hit=0 restricted=0"},
		{"embedded interface", "type MetadataAuthenticator interface { VerifierAuthenticator; AuthenticateMetadata() error }", "summary: hit=0 restricted=0"},
		{"transitive embedded interface", "type ResponseAuthenticator interface { VerifierAuthenticator }; type MetadataAuthenticator interface { ResponseAuthenticator; AuthenticateMetadata() error }", "summary: hit=0 restricted=0"},
		{"imported embedded interface", "import \"io\"; type Stream interface { io.Reader; Close() error }", "summary: hit=0 restricted=0"},
		{"plain single method", "type Documents interface { Read([]byte) (int, error) }", "hit: single-method-interface: Documents"},
		{"embedded single method", "type Reader interface { Read([]byte) (int, error) }; type Documents interface { Reader }", "hit: single-method-interface: Documents"},
		{"empty embedded interface", "type Empty interface {}; type Documents interface { Empty; Read([]byte) (int, error) }", "hit: single-method-interface: Documents"},
		{"overlapping embedded methods", "type Reader interface { Read([]byte) (int, error) }; type Documents interface { Reader; Read([]byte) (int, error) }", "hit: single-method-interface: Documents"},
		{"receiver context", "import \"context\"\ntype Source struct { ctx context.Context }\nfunc (s Source) fetch() {}", "summary: hit=0 restricted=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("brandnew/deep/value.go", "package deep\n"+tc.source+"\n")
			cmd := exec.Command(binary, "-root", root, "-design", filepath.Join(root, "design.md"))
			out, err := cmd.CombinedOutput()
			text := string(out)
			if !strings.Contains(text, tc.want) {
				t.Fatalf("want %q, got %v\n%s", tc.want, err, out)
			}
			clean := strings.HasPrefix(tc.want, "summary:")
			if (err == nil) != clean {
				t.Fatalf("clean=%v, exit=%v\n%s", clean, err, out)
			}
			if !strings.Contains(text, "package: brandnew/deep") || !strings.Contains(text, "package: legacy") || !strings.Contains(text, "package: example") || strings.Contains(text, "banned-verb: Handle: func") && tc.name != "new package" {
				t.Fatalf("package discovery failed:\n%s", out)
			}
		})
	}
	t.Run("ABI names", func(t *testing.T) {
		write("brandnew/deep/value.go", "package deep\n")
		for _, tc := range []struct {
			name, path, source, want string
		}{
			{"log method", "abi", "import (\"context\"; \"log/slog\"); type logProxy struct{}; func (l logProxy) Enabled(context.Context, slog.Level) bool { return true }", "summary: hit=0 restricted=0"},
			{"transaction field", "internal/formatwire", "type PresentInput struct { TransactionData []string }", "summary: hit=0 restricted=0"},
			{"transaction type", "internal/formatwire", "type TransactionData struct{}", "summary: hit=0 restricted=0"},
			{"other receiver", "abi", "type otherProxy struct{}; func (o otherProxy) Enabled() bool { return true }", "hit: predicate-shape: otherProxy.Enabled"},
			{"free function", "abi", "func Enabled() bool { return true }", "hit: predicate-shape: Enabled"},
			{"other field owner", "abi", "type otherInput struct { TransactionData []string }", "hit: noun-suffix: otherInput.TransactionData"},
			{"other field", "abi", "type wirePresentInput struct { OtherData []string }", "hit: noun-suffix: wirePresentInput.OtherData"},
			{"other type", "abi", "type otherTransactionData struct{}", "hit: noun-suffix: otherTransactionData"},
			{"method other path", "otherabi", "type logProxy struct{}; func (l logProxy) Enabled() bool { return true }", "hit: predicate-shape: logProxy.Enabled"},
			{"field other path", "otherabi", "type wirePresentInput struct { TransactionData []string }", "hit: noun-suffix: wirePresentInput.TransactionData"},
			{"type other path", "otherabi", "type wireTransactionData struct{}", "hit: noun-suffix: wireTransactionData"},
			{"type other rule", "internal/formatwire", "type TransactionData func()", "hit: func-type-name: TransactionData"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := tc.path + "/value.go"
				write(path, "package abi\n"+tc.source+"\n")
				t.Cleanup(func() {
					if err := os.Remove(filepath.Join(root, path)); err != nil {
						t.Error(err)
					}
				})
				out, err := exec.Command(binary, "-root", root).CombinedOutput()
				if !strings.Contains(string(out), tc.want) || (err == nil) != strings.HasPrefix(tc.want, "summary:") {
					t.Fatalf("want %q, got %v\n%s", tc.want, err, out)
				}
			})
		}
	})
	t.Run("malformed design", func(t *testing.T) {
		write("brandnew/deep/value.go", "package deep\n")
		write("design.md", "```go\nfunc broken(\n```\n")
		out, err := exec.Command(binary, "-root", root, "-design", filepath.Join(root, "design.md")).CombinedOutput()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || failure.ExitCode() != 2 || !strings.Contains(string(out), "design.md") {
			t.Fatalf("malformed design must exit 2: %v\n%s", err, out)
		}
	})
}
