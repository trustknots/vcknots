//go:build !wasip1

package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/format/sdjwtvc"
	"github.com/trustknots/vcknots/wallet/internal/errconfig"
	"github.com/trustknots/vcknots/wallet/internal/porterr"
	"github.com/trustknots/vcknots/wallet/storage"
	"github.com/trustknots/vcknots/wallet/storage/recovery"
)

type request struct {
	Operation      string `json:"operation"`
	Manifest       string `json:"manifest"`
	Target         string `json:"target"`
	ExpectedSHA256 string `json:"expected_sha256"`
}
type response struct {
	Report recovery.Report `json:"report"`
	Error  string          `json:"error"`
}

type offlineMetadata struct{}

func (offlineMetadata) Fetch(context.Context, string) ([]byte, error) {
	return nil, porterr.ErrUnavailable
}

func parseRequest(raw []byte) (request, error) {
	var r request
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return r, fmt.Errorf("invalid recovery request")
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil || len(members) != 4 {
		return r, fmt.Errorf("invalid recovery request")
	}
	for _, name := range []string{"operation", "manifest", "target", "expected_sha256"} {
		var value string
		if err := json.Unmarshal(members[name], &value); err != nil || bytes.Equal(members[name], []byte("null")) {
			return r, fmt.Errorf("invalid recovery request")
		}
	}
	if r.Manifest == "" {
		return r, fmt.Errorf("manifest required")
	}
	switch r.Operation {
	case "inspect":
		if r.Target != "" || r.ExpectedSHA256 != "" {
			return r, fmt.Errorf("inspect accepts manifest only")
		}
	case "write":
		if r.Target == "" || r.ExpectedSHA256 == "" {
			return r, fmt.Errorf("write requires target and expected source SHA256")
		}
	default:
		return r, fmt.Errorf("unknown recovery operation")
	}
	return r, nil
}

func arguments(args []string, diagnostic io.Writer) (request, error) {
	r := request{}
	if len(args) == 0 {
		return r, fmt.Errorf("usage: recover inspect|write -manifest PROTECTED_MANIFEST [write flags]")
	}
	r.Operation = args[0]
	f := flag.NewFlagSet("recover "+r.Operation, flag.ContinueOnError)
	f.SetOutput(diagnostic)
	f.StringVar(&r.Manifest, "manifest", "", "existing protected manifest.json from bolt inspect")
	if r.Operation == "write" {
		f.StringVar(&r.Target, "target", "", "new schema-6 file; must not exist")
		f.StringVar(&r.ExpectedSHA256, "expected-source-sha256", "", "exact protected original SHA256")
	}
	if err := f.Parse(args[1:]); err != nil {
		return r, err
	}
	if f.NArg() != 0 {
		return r, fmt.Errorf("unexpected recovery arguments")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	return parseRequest(raw)
}

func errorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, recovery.ErrPublicationUnknown):
		return "publication_unknown"
	case errors.Is(err, recovery.ErrNonConvertible):
		return "non_convertible"
	case errors.Is(err, recovery.ErrSourceInvalid):
		return "source_invalid"
	case errors.Is(err, errconfig.ErrConfig):
		return "invalid_arguments"
	case errors.Is(err, storage.ErrConflict):
		return "conflict_fresh_inspection_required"
	case errors.Is(err, credential.ErrSchema):
		return "invalid_storage"
	default:
		return "unavailable"
	}
}

func child(input io.Reader, output io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(input, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return fmt.Errorf("read recovery request")
	}
	r, err := parseRequest(raw)
	if err != nil {
		return err
	}
	sd, err := sdjwtvc.New(sdjwtvc.Options{TypeMetadata: offlineMetadata{}})
	if err != nil {
		return err
	}
	ldp, err := ldpvc.New(ldpvc.Options{})
	if err != nil {
		return err
	}
	options := recovery.Options{Manifest: r.Manifest, Formats: []recovery.Parser{jwtvc.Format{}, sd, ldp}}
	var report recovery.Report
	if r.Operation == "inspect" {
		report, err = recovery.Inspect(context.Background(), options)
	} else {
		report, err = recovery.Write(context.Background(), options, recovery.WriteOptions{Target: r.Target, ExpectedSourceSHA256: r.ExpectedSHA256})
	}
	encoded, encodeErr := json.Marshal(response{Report: report, Error: errorCode(err)})
	if encodeErr != nil {
		return fmt.Errorf("encode recovery result")
	}
	_, err = output.Write(append(encoded, '\n'))
	return err
}

// The command supplies its executable and deadline; the library never reexecutes itself.
func supervise(ctx context.Context, executable string, r request, output io.Writer) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, executable, "_recovery-child")
	cmd.Stdin = bytes.NewReader(raw)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("recovery child failed; write publication may be unknown; retain original and inspect target before retry")
	}
	if ctx.Err() != nil {
		return fmt.Errorf("recovery deadline; write publication may be unknown; inspect target before retry")
	}
	var result response
	if err := json.Unmarshal(stdout.Bytes(), &result, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("invalid recovery child result; write publication may be unknown")
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(stdout.Bytes(), &fields); err != nil || len(fields) != 2 || fields["report"] == nil || fields["error"] == nil || bytes.Equal(fields["report"], []byte("null")) || bytes.Equal(fields["error"], []byte("null")) {
		return fmt.Errorf("invalid recovery child result; write publication may be unknown")
	}
	// Reject truncated/default reports instead of presenting them as successful empty stores.
	var reportFields map[string]jsontext.Value
	if err := json.Unmarshal(fields["report"], &reportFields); err != nil || len(reportFields) != 19 || result.Report.Rows == nil || result.Report.Buckets == nil || result.Report.AllowedChanges == nil {
		return fmt.Errorf("incomplete recovery child result; write publication may be unknown")
	}
	for _, value := range reportFields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("incomplete recovery child result; write publication may be unknown")
		}
	}
	switch result.Error {
	case "", "publication_unknown", "non_convertible", "source_invalid", "invalid_arguments", "conflict_fresh_inspection_required", "invalid_storage", "unavailable":
	default:
		return fmt.Errorf("invalid recovery child error; write publication may be unknown")
	}
	if result.Error == "" && (!result.Report.Complete || result.Report.SourceInvalid || result.Report.Blocked != 0 || (r.Operation == "write" && result.Report.Publication != "published")) {
		return fmt.Errorf("inconsistent recovery child result; write publication may be unknown")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	payload := append(encoded, '\n')
	n, err := output.Write(payload)
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if r.Operation == "write" && (result.Report.Publication == "published" || result.Report.Publication == "publication_unknown") {
			return fmt.Errorf("recovery publication=%s; retain original and inspect target before retry: %w", result.Report.Publication, err)
		}
		return err
	}
	if result.Error != "" {
		return errors.New(result.Error)
	}
	return nil
}

func dispatch(args []string, input io.Reader, output, diagnostic io.Writer) error {
	if len(args) > 0 && args[0] == "_recovery-child" {
		if len(args) != 1 {
			return fmt.Errorf("child accepts stdin only")
		}
		return child(input, output)
	}
	r, err := arguments(args, diagnostic)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve recovery executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return supervise(ctx, executable, r, output)
}

func main() {
	if err := dispatch(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
