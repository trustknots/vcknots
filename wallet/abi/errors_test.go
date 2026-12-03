package abi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trustknots/vcknots/wallet"
)

type codeDeclaration struct {
	Code        string `json:"code"`
	Class       string `json:"class"`
	Declaration string `json:"declaration"`
}

func codeDeclarations(t *testing.T) []codeDeclaration {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declarations []string
	ast.Inspect(file, func(node ast.Node) bool {
		v, ok := node.(*ast.ValueSpec)
		if !ok || len(v.Names) != 1 || v.Names[0].Name != "errorCodes" {
			return true
		}
		for _, element := range v.Values[0].(*ast.CompositeLit).Elts { //nolint:errcheck // The ABI table fixture must be a composite literal.
			value := element.(*ast.CompositeLit).Elts[2] //nolint:errcheck // Each ABI table entry must be a composite literal.
			switch value := value.(type) {
			case *ast.SelectorExpr:
				declarations = append(declarations, value.X.(*ast.Ident).Name+"."+value.Sel.Name) //nolint:errcheck // ABI sentinel declarations must use package-qualified identifiers.
			case *ast.Ident:
				if value.Name == "nil" {
					declarations = append(declarations, "")
				} else {
					declarations = append(declarations, "abi."+value.Name)
				}
			}
		}
		return false
	})
	entries := ErrorCodes()
	if len(declarations) != len(entries) {
		t.Fatal("registry declarations and entries differ")
	}
	out := make([]codeDeclaration, len(entries))
	for i, entry := range entries {
		out[i] = codeDeclaration{Code: entry.Code, Class: entry.Class, Declaration: declarations[i]}
	}
	return out
}

func TestErrorRegistry(t *testing.T) {
	declarations := codeDeclarations(t)
	known := map[string]bool{}
	codes := map[string]bool{}
	for _, entry := range declarations {
		if codes[entry.Code] {
			t.Errorf("duplicate code %s", entry.Code)
		}
		codes[entry.Code] = true
		if entry.Declaration != "" {
			if known[entry.Declaration] {
				t.Errorf("duplicate sentinel %s", entry.Declaration)
			}
			known[entry.Declaration] = true
		}
	}
	for _, dir := range []string{"..", "../key", "../credential", "../presentation", "../issuance", "../protocol/oid4vci", "../protocol/oid4vp", "."} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.VAR {
					continue
				}
				for _, spec := range gen.Specs {
					for _, name := range spec.(*ast.ValueSpec).Names { //nolint:errcheck // A var declaration contains only value specs.
						if !strings.HasPrefix(name.Name, "Err") {
							continue
						}
						declaration := file.Name.Name + "." + name.Name
						if !known[declaration] {
							t.Errorf("public sentinel %s has no frozen code", declaration)
						}
						delete(known, declaration)
					}
				}
			}
		}
	}
	delete(known, "context.Canceled")
	delete(known, "context.DeadlineExceeded")
	for declaration := range known {
		t.Errorf("registry sentinel %s is not declared", declaration)
	}
	data, err := os.ReadFile("testdata/error-codes.json")
	if err != nil {
		t.Fatal(err)
	}
	current, err := Marshal(declarations)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, data) {
		t.Fatalf("frozen codes changed: got %s; want %s", current, data)
	}
}

func TestErrorRefusalAndBindingFault(t *testing.T) {
	cause := errors.New("binding disconnected")
	binding := NewKeyStore(func(context.Context, string, []byte) ([]byte, error) { return nil, cause })
	_, err := binding.Sign(t.Context(), "key", "ES256", nil)
	if !errors.Is(err, cause) || !slices.Equal(NewError(err).Codes, []string{"internal"}) {
		t.Fatalf("binding fault lost its cause or classification: %v", err)
	}
	for _, row := range []struct {
		codes string
		want  []string
	}{{`["future","cancelled"]`, []string{"cancelled"}}, {`["future"]`, []string{"internal"}}} {
		proxy := NewKeyStore(func(context.Context, string, []byte) ([]byte, error) {
			return []byte(fmt.Sprintf(`{"error":{"codes":%s,"message":"refused"}}`, row.codes)), nil
		})
		_, err := proxy.Sign(t.Context(), "key", "ES256", nil)
		if !strings.Contains(err.Error(), "future") || !slices.Equal(NewError(err).Codes, row.want) {
			t.Errorf("unknown code handling: %v, %v", err, NewError(err).Codes)
		}
	}
	for _, data := range []string{`{}`, `{"error":null}`, `{"output":{},"error":{"codes":["internal"],"message":"broken"}}`, `{"output":{},"unknown":1}`} {
		proxy := NewRepository(func(context.Context, string, []byte) ([]byte, error) { return []byte(data), nil })
		if err := proxy.DeleteGrant(t.Context(), "dataset", 0); err == nil {
			t.Errorf("accepted malformed envelope %s", data)
		}
	}
}

func TestBindingCancellationWithLiveContext(t *testing.T) {
	cause := fmt.Errorf("binding disconnected: %w", context.Canceled)
	proxy := NewRepository(func(context.Context, string, []byte) ([]byte, error) {
		return nil, cause
	})
	_, err := proxy.List(t.Context())
	if !errors.Is(err, cause) || errors.Is(err, wallet.ErrUnavailable) || !slices.Equal(NewError(err).Codes, []string{"internal"}) {
		t.Fatalf("unrelated binding cancellation became retryable: %v", err)
	}
}

type lateCancellationContext struct {
	context.Context
	cancel context.CancelFunc
	polls  atomic.Int32
}

func (c *lateCancellationContext) Err() error {
	if c.polls.Add(1) == 3 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestBindingFaultWithLateCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	late := &lateCancellationContext{Context: ctx, cancel: cancel}
	proxy := NewRepository(func(context.Context, string, []byte) ([]byte, error) {
		return nil, fmt.Errorf("another operation: %w", context.Canceled)
	})
	_, err := proxy.List(late)
	if !errors.Is(late.Err(), context.Canceled) || !errors.Is(err, context.Canceled) || errors.Is(err, wallet.ErrUnavailable) || !slices.Equal(NewError(err).Codes, []string{"internal"}) {
		t.Fatalf("late cancellation changed a binding fault's classification: %v", err)
	}
}

func TestNullErrorWithOutput(t *testing.T) {
	proxy := NewRepository(func(_ context.Context, method string, _ []byte) ([]byte, error) {
		if method == "repository.capabilities" {
			return []byte(`{"output":{"repository_version":2,"retire_holder_key":true}}`), nil
		}
		return []byte(`{"output":{},"error":null}`), nil
	})
	if err := proxy.DeleteGrant(t.Context(), "dataset", 0); err != nil {
		t.Fatal(err)
	}
}

func TestConfigurationErrorCode(t *testing.T) {
	cause := fmt.Errorf("outer: %w", wallet.ErrConfig)
	if !slices.Equal(NewError(cause).Codes, []string{"config"}) {
		t.Fatalf("configuration error lost: %v", NewError(cause))
	}
}
