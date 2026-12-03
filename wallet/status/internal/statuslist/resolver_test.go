package statuslist

import (
	"net/http"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
)

func TestCacheEvictsExpiredURIs(t *testing.T) {
	r, err := New(Options{Client: &http.Client{Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	r.lists["expired"] = cachedList{until: fixture.Now}
	r.lists["live"] = cachedList{until: fixture.Now.Add(time.Second)}
	if _, err := r.Resolve(t.Context(), "", credential.VerificationTime{Now: fixture.Now}, nil); err != nil {
		t.Fatal(err)
	}
	if _, expired := r.lists["expired"]; expired || len(r.lists) != 1 {
		t.Fatalf("cache = %+v", r.lists)
	}
}
