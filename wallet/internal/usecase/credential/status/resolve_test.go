package status

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/internal/fixture"
	"github.com/trustknots/vcknots/wallet/status"
	"pgregory.net/rapid"
)

type statusResolverFunc func(string, []status.Query) []status.Outcome

func (statusResolverFunc) Mechanism() credential.StatusMechanism {
	return credential.StatusMechanismTokenStatusList
}

func (f statusResolverFunc) Resolve(_ context.Context, uri string, _ func() credential.VerificationTime, queries []status.Query) ([]status.Outcome, error) {
	return f(uri, queries), nil
}

func TestIncomingStatusOccurrenceOrderProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		uris := rapid.SliceOfN(rapid.SampledFrom([]string{"https://status.example/a", "https://status.example/b", "https://status.example/c"}), 0, 32).Draw(t, "lists")
		var refs []credential.StatusReference
		var want []credential.StatusCheck
		answers := make(map[string][]status.Outcome)
		for i, uri := range uris {
			ref := credential.StatusReference{Mechanism: credential.StatusMechanismTokenStatusList, URI: uri}
			refs = append(refs, ref)
			if rapid.Bool().Draw(t, "unavailable") {
				answers[uri] = append(answers[uri], status.Outcome{Err: status.ErrUnavailable})
				continue
			}
			check := credential.StatusCheck{Reference: ref, Value: i}
			want = append(want, check)
			answers[uri] = append(answers[uri], status.Outcome{Check: check})
		}
		resolver := statusResolverFunc(func(uri string, queries []status.Query) []status.Outcome {
			response, ok := answers[uri]
			if !ok || len(response) != len(queries) {
				t.Fatalf("unexpected batch %q with %d queries", uri, len(queries))
			}
			delete(answers, uri)
			return response
		})
		service := Service{
			Resolvers: map[credential.StatusMechanism]status.Resolver{resolver.Mechanism(): resolver},
			Logger:    slog.New(slog.DiscardHandler),
			Now:       func() time.Time { return fixture.Now },
		}
		got, err := service.ResolveIncomingStatus(t.Context(), refs, credential.IssuerRule{}, credential.Policy{}, credential.Verification{})
		if err != nil || len(answers) != 0 || !slices.EqualFunc(got, want, credential.StatusCheck.Equal) {
			t.Fatalf("checks = %+v, want %+v; pending batches = %d; error = %v", got, want, len(answers), err)
		}
	})
}
