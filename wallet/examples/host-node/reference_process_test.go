//go:build vcknots_admission_candidate

package hostnode_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi/abitest/reftest"
	"github.com/trustknots/vcknots/wallet/storage/bolt"
)

func buildReference(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("short mode skips the reference process")
	}
	binary := filepath.Join(t.TempDir(), "reference")
	build := exec.Command("go", "build", "-tags", "vcknots_admission_candidate", "-o", binary, "./reference")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the reference command: %v\n%s", err, out)
	}
	return binary
}

// referenceProcess sends calls and cancellations over the Node reference stdio protocol.
func referenceProcess(t *testing.T) reftest.ReferenceCallFunc {
	t.Helper()
	binary := buildReference(t)
	command := exec.Command(binary)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var write, mu sync.Mutex
	pending := map[string]chan []byte{}
	next := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		lines := bufio.NewReader(stdout)
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				return
			}
			id, answer, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte(" "))
			mu.Lock()
			if reply := pending[string(id)]; reply != nil {
				reply <- answer
				delete(pending, string(id))
			}
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		if err := stdin.Close(); err != nil {
			t.Error(err)
		}
		<-done
		if err := command.Wait(); err != nil {
			t.Errorf("reference process: %v", err)
		}
	})
	send := func(line string) error {
		write.Lock()
		defer write.Unlock()
		_, err := io.WriteString(stdin, line)
		return err
	}
	return func(ctx context.Context, ref uint64, method string, request []byte) ([]byte, error) {
		reply := make(chan []byte, 1)
		mu.Lock()
		next++
		id := strconv.Itoa(next)
		pending[id] = reply
		mu.Unlock()
		if err := send(fmt.Sprintf("%s %d %s %s\n", id, ref, method, request)); err != nil {
			return nil, err
		}
		select {
		case answer := <-reply:
			return answer, nil
		case <-ctx.Done():
			if err := send("cancel " + id + "\n"); err != nil {
				return nil, err
			}
		case <-done:
			return nil, fmt.Errorf("reference process ended during %s", method)
		}
		select {
		case answer := <-reply:
			return answer, nil
		case <-done:
			return nil, fmt.Errorf("reference process ended during %s", method)
		}
	}
}

// TestReferenceProcessStops runs the shared reference stop contract through
// the stdio entry of the process the Node host forwards its Repository to.
func TestReferenceProcessStops(t *testing.T) {
	reftest.TestReferenceStops(t, referenceProcess, true)
}

var refreshStores = reftest.WriterStores[bolt.Candidate]{
	Create:   bolt.CreateCandidate,
	Seal:     bolt.SealIndexed,
	Activate: bolt.ActivateIndexed,
}

func TestProtectedReferenceRefreshProperty(t *testing.T) {
	reftest.TestProtectedReferenceRefreshProperty(t, referenceProcess(t), refreshStores)
}
