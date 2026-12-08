package presentation_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/trustknots/vcknots/wallet/presentation"
)

func TestTransactionAlgorithmSelection(t *testing.T) {
	f := newFixtures(t)
	for _, row := range []struct {
		name      string
		offers    [][]string
		supported []string
		want      string
	}{
		{"default and immutable supported set", [][]string{{"sha-256"}}, []string{"sha-256"}, "sha-256"},
		{"verifier order", [][]string{{"sha-384", "sha-256"}}, []string{"sha-256", "sha-384"}, "sha-384"},
		{"common algorithm", [][]string{{"sha-512", "sha-384"}, {"sha-384"}}, []string{"sha-256", "sha-384", "sha-512"}, "sha-384"},
		{"no common algorithm", [][]string{{"sha-256"}, {"sha-384"}}, []string{"sha-256", "sha-384"}, ""},
		{"common algorithm unsupported", [][]string{{"sha-1", "sha-256"}, {"sha-1", "sha-384"}}, []string{"sha-256", "sha-384"}, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			req := redirectRequest(query(pidQuery()))
			selection := sel("pid", f.pid)
			selection.TransactionDataAlgorithm = "sha-1"
			for i, algorithms := range row.offers {
				req.TransactionData = append(req.TransactionData, presentation.TransactionData{
					Type: "payment", CredentialIDs: []string{"pid"}, Encoded: "e30", HashAlgorithms: algorithms,
				})
				selection.TransactionData = append(selection.TransactionData, i)
			}
			supported := map[string][]string{"pid": slices.Clone(row.supported)}
			s, err := presentation.NewSession(sessionID, req, policy, f.candidates(), supported)
			if err != nil {
				t.Fatal(err)
			}
			supported["pid"][0] = "sha-1"
			req.TransactionData[0].HashAlgorithms[0] = "sha-1"
			err = s.Select([]presentation.Selection{selection}, nil)
			if row.want == "" {
				if !errors.Is(err, presentation.ErrUnsatisfied) || s.State() != presentation.StateOpen || s.Snapshot().Version != 0 {
					t.Fatalf("Select err=%v state=%v snapshot=%+v", err, s.State(), s.Snapshot())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Snapshot().Selections[0].TransactionDataAlgorithm; got != row.want {
				t.Fatalf("algorithm=%q want %q", got, row.want)
			}
		})
	}
}
