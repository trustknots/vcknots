//go:build capi_test

package main

import (
	"testing"

	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/abi/abitest"
)

func TestOpBinding(t *testing.T) {
	abitest.TestOps(t, func(t *testing.T, ports map[string]abi.HostFunc) abi.OpCallFunc {
		for name, host := range ports {
			h := newTestHost(host, true)
			h.name = name
			if err := h.register(0); err != nil {
				h.destroy()
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := releaseTestPort(h.ref); err != nil {
					t.Error(err)
				}
				calls, releases := h.counts()
				if calls != releases {
					t.Errorf("calls %d releases %d", calls, releases)
				}
				h.destroy()
			})
		}
		return testCallOp
	})
}
