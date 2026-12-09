package keyreservation

import (
	"errors"
	"testing"

	"pgregory.net/rapid"

	"github.com/trustknots/vcknots/wallet/storage"
)

func TestKeyUseReservationsProperty(t *testing.T) {
	rapid.Check(t, func(check *rapid.T) {
		var subject Set
		var users []func()
		var cleanup func()
		for _, action := range rapid.SliceOf(rapid.SampledFrom([]string{
			"use", "cleanup", "finish use", "finish cleanup",
		})).Draw(check, "key operations") {
			switch action {
			case "use":
				release, err := subject.ReserveUse(t.Context(), "instance")
				if cleanup != nil {
					if !errors.Is(err, storage.ErrConflict) || release != nil {
						check.Fatalf("use during cleanup: %v", err)
					}
					continue
				}
				if err != nil || release == nil {
					check.Fatalf("concurrent use: %v", err)
				}
				users = append(users, release)
			case "cleanup":
				release, err := subject.Reserve(t.Context(), "instance")
				if cleanup != nil || len(users) > 0 {
					if !errors.Is(err, storage.ErrConflict) || release != nil {
						check.Fatalf("cleanup during use or cleanup: %v", err)
					}
					continue
				}
				if err != nil || release == nil {
					check.Fatalf("idle cleanup: %v", err)
				}
				cleanup = release
			case "finish use":
				if len(users) > 0 {
					users[0]()
					users[0]()
					users = users[1:]
				}
			case "finish cleanup":
				if cleanup != nil {
					cleanup()
					cleanup()
					cleanup = nil
				}
			}
		}
	})
}
