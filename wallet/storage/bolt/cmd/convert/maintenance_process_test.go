//go:build !wasip1

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "_maintenance-child" {
		mode := os.Getenv("WALLET_CHILD_FIXTURE")
		if mode != "" {
			if path := os.Getenv("WALLET_CHILD_PID"); path != "" {
				if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
					os.Exit(90)
				}
			}
			if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
				os.Exit(91)
			}
			switch mode {
			case "crash":
				os.Exit(92)
			case "timeout":
				time.Sleep(time.Hour)
			default:
				if _, err := fmt.Fprint(os.Stdout, mode); err != nil {
					os.Exit(93)
				}
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestMaintenanceStrictRequests(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `{"operation":"verify","store":"x","id":"x"}`,
		`{"operation":"verify","store":""}`, `{"operation":"verify","store":null}`,
		`{"operation":"verify","store":"x","store":"y"}`, `{"operation":"verify","store":"x"}{}`,
		`{"Operation":"verify","store":"x"}`, `{"operation":"repair","store":"x","incident":"x"}`,
		`{"operation":"inspect","store":"x","evidence":"x","id":""}`,
	} {
		var output bytes.Buffer
		if err := maintenanceChild(strings.NewReader(raw), &output); err == nil || output.Len() != 0 {
			t.Fatal(raw, output.String(), err)
		}
	}
	for _, args := range [][]string{
		{"verify"},
		{"verify", "-store", "x", "extra"},
		{"verify", "-store", "x", "-id", "x"},
		{"inspect", "-store", "x"},
		{"repair", "-store", "x", "-incident", "x"},
		{"_maintenance-child", "pathname"},
	} {
		if err := dispatchCommand(args, strings.NewReader(`{"operation":"verify","store":"x"}`), io.Discard, io.Discard); err == nil {
			t.Fatal(args)
		}
	}
}

func TestMaintenanceParentRejectsChildFailures(t *testing.T) {
	for _, mode := range []string{
		"crash", "timeout", ``, `null`, `{}`, `{"result":null}`, `{"result":null,"error":"","unknown":1}`,
		`{"result":null,"error":null}`, `{"result":null,"error":""}{}`, `{"result":null,"error":"","error":""}`,
		`{"result":{"unexpected":1},"error":""}`,
	} {
		t.Run(mode, func(t *testing.T) {
			if mode == "" {
				mode = " "
			}
			t.Setenv("WALLET_CHILD_FIXTURE", mode)
			pidPath := filepath.Join(t.TempDir(), "child.pid")
			t.Setenv("WALLET_CHILD_PID", pidPath)
			interval := 5 * time.Second
			if mode == "timeout" {
				interval = 100 * time.Millisecond
			} // A real child wait exercises kill and reap.
			ctx, cancel := context.WithTimeout(t.Context(), interval)
			defer cancel()
			var output bytes.Buffer
			if err := superviseMaintenance(ctx, os.Args[0], maintenanceRequest{Operation: "verify", Store: "fixture"}, &output); err == nil || output.Len() != 0 {
				t.Fatal(mode, output.String(), err)
			}
			raw, err := os.ReadFile(pidPath)
			if err != nil {
				t.Fatal("child did not start", err)
			}
			t.Logf("owned child pid=%s returned/reaped mode=%s", raw, mode)
		})
	}
}

func TestMaintenanceParentPreservesSafeReport(t *testing.T) {
	for _, fixture := range []struct {
		operation, body string
		failed          bool
	}{
		{"verify", `{"result":null,"error":""}`, false},
		{"inspect", `{"result":{"manifest":"fixture/manifest.json","repairable":["id"],"problems":["payload_copy: id"]},"error":"bolt: inspect: invalid_storage"}`, true},
	} {
		t.Setenv("WALLET_CHILD_FIXTURE", fixture.body)
		var output bytes.Buffer
		err := superviseMaintenance(t.Context(), os.Args[0], maintenanceRequest{Operation: fixture.operation, Store: "fixture"}, &output)
		if (err != nil) != fixture.failed || output.String() != fixture.body {
			t.Fatal(output.String(), err)
		}
	}
}
