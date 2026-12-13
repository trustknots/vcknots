// Package logging supplies the default for optional injected loggers.
package logging

import "log/slog"

var discard = slog.New(slog.DiscardHandler)

// OrDiscard preserves the supplied logger and discards logs when it is nil.
func OrDiscard(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return discard
	}
	return logger
}
