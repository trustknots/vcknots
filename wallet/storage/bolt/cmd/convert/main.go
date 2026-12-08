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

	"github.com/trustknots/vcknots/wallet/storage/bolt/maintenance"
	"github.com/trustknots/vcknots/wallet/storage/internal/boltimage"
)

func convert(args []string, output io.Writer) error {
	if len(args) > 0 && args[0] == "convert" {
		args = args[1:]
	}
	flags := flag.NewFlagSet("convert", flag.ContinueOnError)
	flags.SetOutput(output)
	source := flags.String("source", "", "retained offline schema-3/4 Bolt file")
	target := flags.String("target", "", "new schema-5 file; must not exist")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *source == "" || *target == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: convert -source OLD -target NEW")
	}
	return boltimage.ConvertLegacy(*source, *target)
}

type maintenanceRequest struct {
	Operation string `json:"operation"`
	Store     string `json:"store"`
	Evidence  string `json:"evidence,omitzero"`
	Incident  string `json:"incident,omitzero"`
	ID        string `json:"id,omitzero"`
}
type maintenanceResponse struct {
	Result jsontext.Value `json:"result"`
	Error  string         `json:"error"`
}

func requestMembers(operation string) []string {
	switch operation {
	case "inspect":
		return []string{"operation", "store", "evidence"}
	case "repair":
		return []string{"operation", "store", "incident", "id"}
	case "verify":
		return []string{"operation", "store"}
	}
	return nil
}

func parseRequest(raw []byte) (maintenanceRequest, error) {
	var request maintenanceRequest
	if err := json.Unmarshal(raw, &request, json.RejectUnknownMembers(true)); err != nil {
		return request, fmt.Errorf("invalid maintenance request")
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil {
		return request, fmt.Errorf("invalid maintenance request")
	}
	members := requestMembers(request.Operation)
	if members == nil || len(fields) != len(members) {
		return request, fmt.Errorf("invalid maintenance request")
	}
	for _, name := range members {
		var value string
		if err := json.Unmarshal(fields[name], &value); err != nil || value == "" {
			return request, fmt.Errorf("invalid maintenance request")
		}
	}
	return request, nil
}

func maintenanceChild(input io.Reader, output io.Writer) error {
	raw, err := io.ReadAll(input)
	if err != nil {
		return fmt.Errorf("read maintenance request")
	}
	request, err := parseRequest(raw)
	if err != nil {
		return err
	}
	var result any
	switch request.Operation {
	case "inspect":
		result, err = maintenance.Inspect(request.Store, request.Evidence)
	case "repair":
		result, err = maintenance.Repair(request.Store, request.Incident, request.ID)
	case "verify":
		err = maintenance.Verify(request.Store)
	}
	response := maintenanceResponse{}
	var encodeErr error
	response.Result, encodeErr = json.Marshal(result)
	if encodeErr != nil {
		return fmt.Errorf("encode maintenance result")
	}
	if err != nil {
		response.Error = err.Error()
	}
	encoded, encodeErr := json.Marshal(response)
	if encodeErr != nil {
		return fmt.Errorf("encode maintenance result")
	}
	if _, writeErr := output.Write(append(encoded, '\n')); writeErr != nil {
		return fmt.Errorf("write maintenance result")
	}
	return nil
}

func maintenanceArguments(args []string, output io.Writer) (maintenanceRequest, error) {
	request := maintenanceRequest{Operation: args[0]}
	flags := flag.NewFlagSet(request.Operation, flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&request.Store, "store", "", "stopped store pathname")
	switch request.Operation {
	case "inspect":
		flags.StringVar(&request.Evidence, "evidence", "", "fresh private evidence directory")
	case "repair":
		flags.StringVar(&request.Incident, "incident", "", "protected manifest.json")
		flags.StringVar(&request.ID, "id", "", "credential ID")
	case "verify":
	default:
		return request, fmt.Errorf("unknown maintenance operation")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return request, err
	}
	if flags.NArg() != 0 {
		return request, fmt.Errorf("unexpected maintenance arguments")
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return request, err
	}
	return parseRequest(raw)
}

func hasResultMembers(raw []byte, names ...string) bool {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if fields[name] == nil || bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
			return false
		}
	}
	return true
}

// The command owns its executable and process deadline; bolt never guesses a caller binary.
func superviseMaintenance(ctx context.Context, executable string, request maintenanceRequest, output io.Writer) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, executable, "_maintenance-child")
	command.Stdin = bytes.NewReader(raw)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return fmt.Errorf("maintenance child failed; repair outcome may be unknown; retain incident and follow receipt retry")
	}
	if ctx.Err() != nil {
		return fmt.Errorf("maintenance deadline; repair outcome may be unknown; retain incident and follow receipt retry")
	}
	var response maintenanceResponse
	if err := json.Unmarshal(stdout.Bytes(), &response, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("invalid maintenance child result")
	}
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(stdout.Bytes(), &fields); err != nil || len(fields) != 2 || fields["result"] == nil || fields["error"] == nil || bytes.Equal(bytes.TrimSpace(fields["error"]), []byte("null")) {
		return fmt.Errorf("invalid maintenance child result")
	}
	if request.Operation == "inspect" {
		var result maintenance.Inspection
		if err := json.Unmarshal(response.Result, &result, json.RejectUnknownMembers(true)); err != nil || !hasResultMembers(response.Result, "manifest", "repairable", "problems") {
			return fmt.Errorf("invalid inspection result")
		}
	} else if request.Operation == "repair" {
		var result maintenance.RepairReceipt
		if err := json.Unmarshal(response.Result, &result, json.RejectUnknownMembers(true)); err != nil || !hasResultMembers(response.Result, "incident", "namespace", "id", "added_version", "version", "codec", "digest") {
			return fmt.Errorf("invalid repair result")
		}
	} else if !bytes.Equal(bytes.TrimSpace(response.Result), []byte("null")) {
		return fmt.Errorf("invalid verification result")
	}
	if _, err := output.Write(stdout.Bytes()); err != nil {
		return err
	}
	if response.Error != "" {
		return errors.New(response.Error)
	}
	return nil
}

func dispatchCommand(args []string, input io.Reader, output, diagnostic io.Writer) error {
	if len(args) > 0 && args[0] == "_maintenance-child" {
		if len(args) != 1 {
			return fmt.Errorf("maintenance child accepts stdin only")
		}
		return maintenanceChild(input, output)
	}
	if len(args) > 0 && requestMembers(args[0]) != nil {
		request, err := maintenanceArguments(args, diagnostic)
		if err != nil {
			return err
		}
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve maintenance executable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return superviseMaintenance(ctx, executable, request, output)
	}
	return convert(args, diagnostic)
}

func main() {
	if err := dispatchCommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
