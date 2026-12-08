package oid4vp_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

func TestExchangeTransitions(t *testing.T) {
	states := []string{"Open", "Selected", "Approved", "Declined", "Delivered", "Undelivered", "Unknown", "Refused", "RefusedDeclined", "RestoredApproved", "RestoredSelected", "RestoredDeclined", "RestoredRefused", "RestoredRefusedDeclined", "Zero"}
	ops := []string{"Session", "Select", "View", "Approve", "Decline", "Send", "Checkpoint", "Authenticate"}
	allowed := map[string]map[string]bool{
		"Open":      {"Session": true, "Select": true, "Decline": true, "Checkpoint": true, "Authenticate": true},
		"Selected":  {"Session": true, "Select": true, "View": true, "Approve": true, "Decline": true, "Checkpoint": true, "Authenticate": true},
		"Approved":  {"Session": true, "View": true, "Decline": true, "Send": true, "Checkpoint": true, "Authenticate": true},
		"Declined":  {"Session": true, "Send": true, "Checkpoint": true, "Authenticate": true},
		"Delivered": {"Session": true}, "Undelivered": {"Session": true}, "Unknown": {"Session": true},
		"Refused":          {"Session": true, "Decline": true, "Checkpoint": true, "Authenticate": true},
		"RefusedDeclined":  {"Session": true, "Send": true, "Checkpoint": true, "Authenticate": true},
		"RestoredApproved": {"Authenticate": true}, "RestoredSelected": {"Authenticate": true}, "RestoredDeclined": {"Authenticate": true}, "RestoredRefused": {"Authenticate": true}, "RestoredRefusedDeclined": {"Authenticate": true},
	}
	for _, from := range states {
		for _, op := range ops {
			t.Run(from+"/"+op, func(t *testing.T) {
				f := newExchangeFixture(t)
				v := f.values(t, "direct_post")
				refused := from == "Refused" || from == "RefusedDeclined" || from == "RestoredRefused" || from == "RestoredRefusedDeclined"
				if refused {
					v.Del("nonce")
				}
				e, err := f.client.ReceiveRequest(t.Context(), invocationURL(v))
				if err != nil && !refused {
					t.Fatal(err)
				}
				s, err := e.Session()
				if err != nil {
					t.Fatal(err)
				}
				if from == "Selected" || from == "Approved" || from == "Delivered" || from == "Undelivered" || from == "Unknown" || from == "RestoredApproved" || from == "RestoredSelected" {
					s = selectExchange(t, e, f.id)
					if from != "Selected" && from != "RestoredSelected" {
						if err := s.Approve(s.Snapshot().Version); err != nil {
							t.Fatal(err)
						}
					}
				}
				if from == "Declined" || from == "RefusedDeclined" || from == "RestoredDeclined" || from == "RestoredRefusedDeclined" {
					if _, err := s.Decline(0); err != nil {
						t.Fatal(err)
					}
				}
				if from == "Delivered" || from == "Undelivered" || from == "Unknown" {
					if from == "Undelivered" {
						f.status.Store(http.StatusBadRequest)
					}
					if from == "Unknown" {
						f.http.Transport = unavailableTransport{errors.New("disconnected")}
					}
					_, sendErr := e.Send(t.Context())
					if (sendErr == nil) != (from == "Delivered") {
						t.Fatalf("reach %s: %v", from, sendErr)
					}
				}
				restored := from == "RestoredApproved" || from == "RestoredRefused" || from == "RestoredSelected" || from == "RestoredDeclined" || from == "RestoredRefusedDeclined"
				if restored {
					raw, err := e.Checkpoint()
					if err != nil {
						t.Fatal(err)
					}
					e, err = f.client.Restore(raw)
					if err != nil {
						t.Fatal(err)
					}
				}
				if from == "Zero" {
					e = &oid4vp.Exchange{}
				}
				before := f.posts.Load()
				switch op {
				case "Session":
					_, err = e.Session()
				case "Send":
					_, err = e.Send(t.Context())
				case "Checkpoint":
					_, err = e.Checkpoint()
				case "Authenticate":
					_, err = e.Authenticate(t.Context())
				default:
					s, err = e.Session()
					if err == nil {
						switch op {
						case "Select":
							err = s.Select([]presentation.Selection{{QueryID: "identity", CredentialID: f.id}}, nil)
						case "View":
							_, err = s.View()
						case "Approve":
							err = s.Approve(s.Snapshot().Version)
						case "Decline":
							_, err = s.Decline(0)
						}
					}
				}
				if allowed[from][op] {
					if op == "Authenticate" && refused {
						if !errors.Is(err, presentation.ErrMalformed) {
							t.Fatalf("authenticated refusal lost: %v", err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
				} else {
					want := presentation.ErrState
					if restored {
						want = presentation.ErrUnauthenticated
					}
					if from == "Zero" {
						want = wallet.ErrConfig
					}
					if !errors.Is(err, want) {
						t.Fatalf("%s from %s: %v, want %v", op, from, err, want)
					}
				}
				if restored && op == "Authenticate" {
					session, sessionErr := e.Session()
					want := map[string]presentation.State{"RestoredApproved": presentation.StateApproved, "RestoredSelected": presentation.StateSelected, "RestoredDeclined": presentation.StateClosed, "RestoredRefused": presentation.StateRefused, "RestoredRefusedDeclined": presentation.StateClosed}[from]
					if sessionErr != nil || session.State() != want {
						t.Fatalf("restored state=%v err=%v", session, sessionErr)
					}
				}

				posts := int32(0)
				if allowed[from][op] && op == "Send" {
					posts = 1
				}
				if f.posts.Load()-before != posts {
					t.Fatalf("%s from %s posted %d times", op, from, f.posts.Load()-before)
				}
				if allowed[from][op] && op == "Send" {
					if _, err := e.Send(t.Context()); !errors.Is(err, presentation.ErrState) || f.posts.Load()-before != 1 {
						t.Fatalf("response repeated: %v", err)
					}
				}
			})
		}
	}
}
