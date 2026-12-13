package abi

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"time"
)

type logAttribute struct {
	Key   string         `json:"key"`
	Value any            `json:"value,omitzero"`
	Group []logAttribute `json:"group,omitempty"`
}
type logRecord struct {
	Time       time.Time      `json:"time"`
	Level      string         `json:"level"`
	Message    string         `json:"message"`
	Attributes []logAttribute `json:"attributes"`
}

// NewLogSink returns a host log handler with every level enabled.
func NewLogSink(host HostFunc) slog.Handler { return logProxy{host: host} }

type logProxy struct {
	host       HostFunc
	attributes []logAttribute
	groups     []string
}

func (p logProxy) Enabled(context.Context, slog.Level) bool { return true }
func (p logProxy) Handle(ctx context.Context, record slog.Record) error {
	var attrs []logAttribute
	record.Attrs(func(attr slog.Attr) bool { attrs = append(attrs, logAttributes([]slog.Attr{attr})...); return true })
	attrs = append(slices.Clone(p.attributes), groupAttributes(p.groups, attrs)...)
	return p.host.invoke(ctx, "log.handle", logRecord{Time: record.Time, Level: record.Level.String(), Message: record.Message, Attributes: attrs}, &struct{}{})
}

func (p logProxy) WithAttrs(attrs []slog.Attr) slog.Handler {
	p.attributes = append(slices.Clone(p.attributes), groupAttributes(p.groups, logAttributes(attrs))...)
	return p
}

func (p logProxy) WithGroup(name string) slog.Handler {
	if name != "" {
		p.groups = append(slices.Clone(p.groups), name)
	}
	return p
}

func logAttributes(attrs []slog.Attr) []logAttribute {
	var out []logAttribute
	for _, attr := range attrs {
		value := attr.Value.Resolve()
		if value.Kind() == slog.KindGroup {
			group := logAttributes(value.Group())
			if len(group) == 0 {
				continue
			}
			if attr.Key == "" {
				out = append(out, group...)
			} else {
				out = append(out, logAttribute{Key: attr.Key, Group: group})
			}
		} else if attr.Key != "" || value.Any() != nil {
			var encoded any
			switch value.Kind() {
			case slog.KindBool:
				encoded = value.Bool()
			case slog.KindInt64:
				encoded = value.Int64()
			case slog.KindDuration:
				encoded = int64(value.Duration())
			case slog.KindUint64:
				encoded = value.Uint64()
			case slog.KindFloat64:
				number := value.Float64()
				if math.IsNaN(number) || math.IsInf(number, 0) {
					encoded = value.String()
				} else {
					encoded = number
				}
			case slog.KindTime:
				encoded = value.Time().Format(time.RFC3339Nano)
			default:
				encoded = value.String()
			}
			out = append(out, logAttribute{Key: attr.Key, Value: encoded})
		}
	}
	return out
}

func groupAttributes(groups []string, attrs []logAttribute) []logAttribute {
	if len(attrs) == 0 {
		return nil
	}
	for i := len(groups) - 1; i >= 0; i-- {
		attrs = []logAttribute{{Key: groups[i], Group: attrs}}
	}
	return attrs
}
