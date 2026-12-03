package oid4vci

import (
	"context"

	"github.com/trustknots/vcknots/wallet/issuance"
)

func notificationEvent(event any) string {
	switch e := event.(type) {
	case issuance.Completed:
		return "credential_accepted"
	case issuance.Failed:
		if e.ByUser {
			return "credential_deleted"
		}
		return "credential_failure"
	default:
		return ""
	}
}

func (f *Flow) notify(ctx context.Context, event any) {
	if err := f.sendNotification(ctx, event); err != nil {
		// Notifications are optional (OpenID4VCI §11), so delivery failure cannot change issuance.
		f.client.options.Logger.WarnContext(ctx, "credential notification unavailable", "count", 1, "error", "unavailable")
	}
}

func (f *Flow) sendNotification(ctx context.Context, event any) error {
	name := notificationEvent(event)
	if name == "" || f.notificationID == "" || f.metadata.NotificationEndpoint == "" || f.notified[f.notificationID] {
		return nil
	}
	if err := f.validateRegistration(); err != nil {
		return err
	}
	raw, err := marshalMessage(map[string]any{"notification_id": f.notificationID, "event": name})
	if err != nil {
		return err
	}
	if f.notified == nil {
		f.notified = map[string]bool{}
	}
	f.notified[f.notificationID] = true
	stage := f.stage
	defer func() { f.stage = stage }()
	_, err = f.post(ctx, f.metadata.NotificationEndpoint, "application/json", raw, resourceRequest)
	return err
}
