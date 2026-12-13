package sdjwtvc_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/internal/httpfetch"
)

func TestHTTPTypeMetadata(t *testing.T) {
	var requests atomic.Int64
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/json" {
			t.Error("metadata request must GET application/json")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", int(httpfetch.DefaultLimit)+1))) //nolint:errcheck // The client may close the response on reaching its body limit.
		default:
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(`{"vct":"urn:example:id"}`)); err != nil {
				t.Error(err)
			}
		}
	}))
	client.Timeout = time.Second
	source, err := sdjwtvc.NewHTTPTypeMetadata(client)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := source.Fetch(t.Context(), server.URL+"/ok")
	if err != nil || string(raw) != `{"vct":"urn:example:id"}` {
		t.Fatalf("Fetch = %s, %v", raw, err)
	}
	for _, path := range []string{"/redirect", "/missing", "/large"} {
		before := requests.Load()
		_, err := source.Fetch(t.Context(), server.URL+path)
		if !errors.Is(err, wallet.ErrUnavailable) || requests.Load() != before+1 {
			t.Fatalf("Fetch %s = %v, requests=%d", path, err, requests.Load()-before)
		}
		if path == "/large" && !errors.Is(err, httpfetch.ErrBodyTooLarge) {
			t.Fatalf("body limit cause lost: %v", err)
		}
	}
	before := requests.Load()
	if _, err := source.Fetch(t.Context(), strings.Replace(server.URL, "https:", "http:", 1)); !errors.Is(err, httpfetch.ErrScheme) || !errors.Is(err, wallet.ErrUnavailable) || requests.Load() != before {
		t.Fatalf("HTTP scheme = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Fetch(ctx, server.URL); !errors.Is(err, context.Canceled) || !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("cancellation cause lost: %v", err)
	}
	if _, err := source.Fetch(t.Context(), "%"); !errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("malformed URL = %v", err)
	}
}

func TestConfigurationErrors(t *testing.T) {
	for _, options := range []sdjwtvc.Options{{}, {TypeMetadata: (*sdjwtvc.HTTPTypeMetadata)(nil)}, {Policy: sdjwtvc.MetadataPolicy(100)}} {
		if _, err := sdjwtvc.New(options); !errors.Is(err, wallet.ErrConfig) {
			t.Fatalf("New = %v, want ErrConfig", err)
		}
	}
	if _, err := sdjwtvc.NewHTTPTypeMetadata(nil); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("nil client = %v", err)
	}
	var source sdjwtvc.HTTPTypeMetadata
	if _, err := source.Fetch(t.Context(), "%"); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("zero source with malformed input = %v", err)
	}
	sourceWithoutTimeout, err := sdjwtvc.NewHTTPTypeMetadata(&http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceWithoutTimeout.Fetch(t.Context(), "https://type.example/id"); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("unbounded fetch = %v", err)
	}
	var format sdjwtvc.Format
	if _, err := format.VerifyProof(t.Context(), nil, nil, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, wallet.ErrConfig) || errors.Is(err, wallet.ErrUnavailable) {
		t.Fatalf("zero format with malformed input = %v", err)
	}
}

func TestHTTPMetadataVerification(t *testing.T) {
	s := newSample(t)
	var requests atomic.Int64
	const document = `{"vct":%q,"display":[{"locale":"en","name":"Identity"}]}`
	server, client := fixture.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if _, err := fmt.Fprintf(w, document, "https://"+r.Host+"/type"); err != nil {
			t.Error(err)
		}
	}))
	client.Timeout = time.Second
	source, err := sdjwtvc.NewHTTPTypeMetadata(client)
	if err != nil {
		t.Fatal(err)
	}
	f := newFormat(t, source, sdjwtvc.MetadataPolicyRequired)
	uri := server.URL + "/type"
	raw := signToken(t, map[string]any{"vct": uri, "vct#integrity": integrityText([]byte(fmt.Sprintf(document, uri))), "name": "Alice"})
	if _, err := f.Parse(t.Context(), raw); err != nil || requests.Load() != 0 {
		t.Fatalf("Parse fetched metadata: %v", err)
	}
	v, err := f.VerifyProof(t.Context(), raw, s.keys, credential.VerificationTime{Now: fixture.Now})
	if err != nil || len(v.Display) != 1 || v.Display[0].Name != "Identity" || requests.Load() != 1 {
		t.Fatalf("HTTP metadata verification = %+v, %v; calls=%d", v, err, requests.Load())
	}
	bad := signToken(t, map[string]any{"vct": uri, "vct#integrity": integrityText([]byte("different"))})
	if _, err := f.VerifyProof(t.Context(), bad, s.keys, credential.VerificationTime{Now: fixture.Now}); !errors.Is(err, credential.ErrRefused) {
		t.Fatalf("HTTP metadata integrity mismatch = %v", err)
	}
}
