package credential_test

import (
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"pgregory.net/rapid"
)

func TestCredentialStatusHistoryProperty(t *testing.T) {
	initial := newFixture().mustAccept(t)
	meanings := []credential.Meaning{credential.MeaningValid, credential.MeaningSuspended, credential.MeaningRevoked}
	rapid.Check(t, func(t *rapid.T) {
		c := initial
		want := initial.Status()[0]
		for range rapid.IntRange(1, 32).Draw(t, "status updates") {
			check := credential.StatusCheck{
				Reference: ref,
				Meaning:   rapid.SampledFrom(meanings).Draw(t, "status"),
				CheckedAt: now.Add(time.Duration(rapid.IntRange(-5, 10).Draw(t, "seconds")) * time.Second),
				Final:     rapid.Bool().Draw(t, "final"),
			}
			var err error
			c, err = c.WithStatus(check)
			if err != nil {
				t.Fatal(err)
			}
			if !want.Final && !check.CheckedAt.Before(want.CheckedAt) {
				want = check
			}
			if got := c.Status(); len(got) != 1 || !got[0].CheckedAt.Equal(want.CheckedAt) || got[0].Meaning != want.Meaning || got[0].Final != want.Final {
				t.Fatalf("status history = %+v; want %+v", got, want)
			}
		}
	})
}

func TestStatusReferenceAcceptsAdapterDefinedMechanism(t *testing.T) {
	ref := credential.StatusReference{
		Mechanism: "example-status",
		URI:       "https://issuer.example/status",
		Index:     42,
	}
	if err := ref.Validate(); err != nil {
		t.Fatalf("valid adapter reference: %v", err)
	}
}
