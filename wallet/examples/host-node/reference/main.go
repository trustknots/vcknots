//go:build vcknots_admission_candidate

// Command reference serves the host-selected reference Repository to the
// Node host over stdio, as a local process of its own.
//
// A call line is "<id> <reference> <method> <request JSON>" and its answer
// line is "<id> <response JSON>"; the request and response bytes pass
// through unchanged, so the reference alone reads and answers the
// Repository wire. "cancel <id>" cancels the context of an accepted call.
// "hold <method>" makes the next call of method announce "held <id>" and
// wait for its cancellation or deadline before it reaches the reference, so
// a test can cancel a call the process has accepted and see the reference
// refuse it.
//
// A call also ends at its deadline_ms. The end of input cancels every call
// in flight, which still answers, and the process exits once they have; it
// holds every bbolt file it opened until a reference.release or its exit.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet/abi/reference"
)

func main() {
	table := reference.NewTable(nil)
	in := bufio.NewReader(os.Stdin)
	// input ends when the host closes stdin; every call derives from it.
	input, endInput := context.WithCancel(context.Background())
	var write, mu sync.Mutex
	var calls sync.WaitGroup
	cancels := map[string]context.CancelFunc{}
	held := map[string]bool{}
	answer := func(format string, args ...any) {
		write.Lock()
		defer write.Unlock()
		if _, err := fmt.Fprintf(os.Stdout, format, args...); err != nil {
			fmt.Fprintln(os.Stderr, "reference: write:", err)
			os.Exit(1)
		}
	}
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "reference: "+format+"\n", args...)
		os.Exit(2)
	}
	for {
		line, err := in.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			break
		}
		fields := bytes.SplitN(bytes.TrimSuffix(line, []byte("\n")), []byte(" "), 4)
		switch {
		case len(fields) == 2 && string(fields[0]) == "cancel":
			mu.Lock()
			if cancel := cancels[string(fields[1])]; cancel != nil {
				cancel()
			}
			mu.Unlock()
			continue
		case len(fields) == 2 && string(fields[0]) == "hold":
			mu.Lock()
			held[string(fields[1])] = true
			mu.Unlock()
			continue
		case len(fields) != 4:
			fail("malformed frame %q", line)
		}
		id, method := string(fields[0]), string(fields[2])
		ref, err := strconv.ParseUint(string(fields[1]), 10, 64)
		if err != nil {
			fail("reference %q: %v", fields[1], err)
		}
		ctx, cancel := context.WithCancel(input)
		mu.Lock()
		if _, ok := cancels[id]; ok {
			fail("call %s is already in flight", id)
		}
		cancels[id] = cancel
		hold := held[method]
		delete(held, method)
		mu.Unlock()
		calls.Go(func() {
			defer func() {
				mu.Lock()
				delete(cancels, id)
				mu.Unlock()
				cancel()
			}()
			if hold {
				answer("held %s\n", id)
				waitHeld(ctx, fields[3])
			}
			response, err := table.Call(ctx, ref, method, fields[3])
			if err != nil {
				fail("%s: %v", method, err)
			}
			answer("%s %s\n", id, response)
		})
	}
	endInput()
	calls.Wait()
}

// waitHeld waits until ctx ends or the request's deadline_ms passes; the
// reference then decides the call as it finds it.
func waitHeld(ctx context.Context, request []byte) {
	var r struct {
		DeadlineMS int64 `json:"deadline_ms"`
	}
	if json.Unmarshal(request, &r) == nil && r.DeadlineMS != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(r.DeadlineMS))
		defer cancel()
	}
	<-ctx.Done()
}
