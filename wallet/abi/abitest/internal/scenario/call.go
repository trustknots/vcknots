package scenario

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
)

// OpClient exchanges JSON envelopes with a Wallet operation binding.
type OpClient struct {
	T    *testing.T
	Call abi.OpCallFunc
}

func (c OpClient) Invoke(ctx context.Context, ref uint64, op string, in any) ([]jsontext.Value, error) {
	input, err := abi.Marshal(in)
	if err != nil {
		return nil, err
	}
	request := abi.Request{Input: input}
	if deadline, ok := ctx.Deadline(); ok {
		// The deadline is the cancellation every binding carries.
		request.DeadlineMS = deadline.UnixMilli()
	}
	req, err := abi.Marshal(request)
	if err != nil {
		return nil, err
	}
	data, err := c.Call(ctx, ref, op, req)
	if err != nil {
		return nil, err
	}
	var response struct {
		Output []jsontext.Value `json:"output"`
		Error  *abi.Error       `json:"error"`
	}
	if err := abi.Unmarshal(data, &response); err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if response.Error != nil {
		return response.Output, response.Error
	}
	return response.Output, nil
}

func (c OpClient) Must(ref uint64, op string, in any) []jsontext.Value {
	c.T.Helper()
	out, err := c.Invoke(c.T.Context(), ref, op, in)
	if err != nil {
		c.T.Fatalf("%s: %v", op, err)
	}
	return out
}

func (c OpClient) Handle(values []jsontext.Value) uint64 {
	c.T.Helper()
	if len(values) == 0 {
		c.T.Fatal("missing handle output")
	}
	var ref uint64
	if err := abi.Unmarshal(values[0], &ref); err != nil || ref == 0 {
		c.T.Fatalf("handle %s: %v", values[0], err)
	}
	return ref
}
