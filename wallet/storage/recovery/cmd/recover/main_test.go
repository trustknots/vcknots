//go:build !wasip1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/storage/recovery"
)

func TestArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"export"}, {"inspect"}, {"write", "-manifest", "manifest.json"}, {"inspect", "-manifest", "manifest.json", "-target", "new"}, {"write", "-manifest", "manifest.json", "-target", "new", "-expected-source-sha256", "abc", "extra"}, {"_recovery-child", "extra"}} {
		if err := dispatch(args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Fatal("invalid arguments admitted", args)
		}
	}
	for _, args := range [][]string{{"inspect", "-manifest", "manifest.json"}, {"write", "-manifest", "manifest.json", "-target", "new", "-expected-source-sha256", strings.Repeat("a", 64)}} {
		if _, err := arguments(args, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStrictRequest(t *testing.T) {
	for _, raw := range []string{`{}`, `{"operation":"inspect","manifest":"x","target":"","expected_sha256":null}`, `{"operation":"inspect","operation":"write","manifest":"x","target":"","expected_sha256":""}`, `{"operation":"inspect","manifest":"x","target":"","expected_sha256":"","evidence":{}}`, `{"operation":"inspect","manifest":"x","target":"new","expected_sha256":""}`} {
		if _, err := parseRequest([]byte(raw)); err == nil {
			t.Fatal("unsafe request accepted", raw)
		}
	}
}

func TestSafeChildResponse(t *testing.T) {
	raw := `{"operation":"inspect","manifest":"does-not-exist-secret-name","target":"","expected_sha256":""}`
	if err := child(strings.NewReader(raw+strings.Repeat(" ", 1<<20)), io.Discard); err == nil {
		t.Fatal("oversized request truncated and accepted")
	}
	var out bytes.Buffer
	if err := child(strings.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "does-not-exist-secret-name") {
		t.Fatal("error leaked path/cause")
	}
	var result response
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Error == "" || result.Report.Complete || !result.Report.SourceInvalid {
		t.Fatal("failed source reported as success")
	}
	for _, test := range []struct {
		err  error
		want string
	}{{errors.New("raw secret"), "unavailable"}, {recovery.ErrNonConvertible, "non_convertible"}, {recovery.ErrPublicationUnknown, "publication_unknown"}, {recovery.ErrSourceInvalid, "source_invalid"}, {wallet.ErrConfig, "invalid_arguments"}, {wallet.ErrConflict, "conflict_fresh_inspection_required"}} {
		if got := errorCode(test.err); got != test.want {
			t.Fatal(got, test.want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := supervise(ctx, "unavailable-child", request{}, io.Discard); err == nil {
		t.Fatal("failed child accepted")
	}
}
