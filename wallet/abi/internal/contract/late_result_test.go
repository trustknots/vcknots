package contract_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
)

func TestLateHostResult(t *testing.T) {
	for _, port := range []string{"key_store", "repository"} {
		for _, end := range []struct {
			name string
			ctx  func(context.Context) (context.Context, context.CancelFunc)
			want error
			code string
		}{
			{"cancelled", context.WithCancel, context.Canceled, "call_cancelled"},
			{"expired", func(parent context.Context) (context.Context, context.CancelFunc) {
				return context.WithTimeout(parent, time.Second)
			}, context.DeadlineExceeded, "deadline_exceeded"},
		} {
			for _, result := range []struct {
				name string
				data string
			}{
				{"success", `{"output":["ES256"]}`},
				{"binding_error", ""},
				{"cancellation_error", ""},
				{"port_error", `{"error":{"codes":["not_found"],"message":"missing"}}`},
				{"malformed_response", `{"output":`},
				{"malformed_output", `{"output":42}`},
			} {
				t.Run(port+"/"+end.name+"/"+result.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ctx, cancel := end.ctx(t.Context())
						defer cancel()
						calls := 0
						var hostErr error
						host := abi.HostFunc(func(received context.Context, _ string, _ []byte) ([]byte, error) {
							calls++
							if received != ctx || ctx.Err() != nil {
								t.Fatal("host did not receive the original live context")
							}
							if errors.Is(end.want, context.Canceled) {
								cancel()
							}
							<-ctx.Done()
							switch result.name {
							case "binding_error":
								hostErr = fmt.Errorf("host disconnected: %w", wallet.ErrUnavailable)
							case "cancellation_error":
								hostErr = fmt.Errorf("host stopped: %w", ctx.Err())
							}
							return []byte(result.data), hostErr
						})
						var count int
						var err error
						codes := []string{end.code}
						if port == "repository" {
							values, callErr := abi.NewRepository(host).ListPendingKeyDeletions(ctx)
							count, err = len(values), callErr
							codes = append([]string{"unavailable"}, codes...)
						} else {
							values, callErr := abi.NewKeyStore(host).Algorithms(ctx)
							count, err = len(values), callErr
						}
						if calls != 1 || count != 0 || !errors.Is(err, end.want) {
							t.Fatalf("late result accepted or context cause lost: calls=%d, values=%d, err=%v", calls, count, err)
						}
						if got := abi.NewError(err).Codes; !slices.Equal(got, codes) {
							t.Fatalf("late result classification=%v, want %v: %v", got, codes, err)
						}
						if result.name == "cancellation_error" && !errors.Is(err, hostErr) {
							t.Fatalf("host cancellation cause lost: %v", err)
						}
					})
				})
			}
		}
	}
}
