package integration_test

import (
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/internal/integration/internal/scenario"
)

func TestNewRefusesNegativeStatusRecheck(t *testing.T) {
	o, _, _ := scenario.Options(t)
	o.StatusRecheck = -time.Nanosecond
	if w, err := wallet.New(o); w != nil || !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("New = %v, %v; want nil, ErrConfig", w, err)
	}
}
