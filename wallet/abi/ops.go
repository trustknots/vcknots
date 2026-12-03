package abi

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
	"github.com/trustknots/vcknots/wallet/key"
	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/profile/haip"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vci"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp"
)

// PortLookupFunc resolves a host registration without invoking its port.
type PortLookupFunc func(name string) (HostFunc, error)

// OpTableOptions supplies the host runtime dependencies used to construct Wallets.
type OpTableOptions struct {
	Now      func() time.Time
	NewID    func() string // Must generate unique, unpredictable identifiers.
	NewToken func() string // Must generate distinct URL-safe tokens with at least 128 bits of entropy.
}

// OpTable owns one wallet and its explicitly released aggregate handles.
type OpTable struct {
	objects ObjectTable
	ports   PortLookupFunc
	options OpTableOptions
	mu      sync.Mutex
	wallet  uint64
	guards  map[any]*opGuard
	handles map[any]uint64
}

// NewOpTable constructs an independent binding instance over registered host ports.
func NewOpTable(ports PortLookupFunc) *OpTable {
	return NewOpTableWithOptions(ports, OpTableOptions{})
}

// NewOpTableWithOptions constructs an independent binding with host runtime dependencies.
func NewOpTableWithOptions(ports PortLookupFunc, options OpTableOptions) *OpTable {
	return &OpTable{ports: ports, options: options}
}

type (
	opGuard struct{ inFlight int }
	opFrame struct {
		owner uint64
		held  map[*opGuard]bool
	}
)
type opFrameKey struct{}

func (t *OpTable) acquire(frame *opFrame, value any) error {
	guard := t.guards[value]
	if guard == nil {
		return ErrReference
	}
	if frame.held[guard] {
		return nil
	}
	if _, shared := value.(*opWallet); !shared && guard.inFlight != 0 {
		return ErrBusy
	}
	guard.inFlight++
	frame.held[guard] = true
	frame.owner = t.wallet
	return nil
}

type opWallet struct {
	wallet *wallet.Wallet
	vci    *oid4vci.Client
	vp     *oid4vp.Client
}
type opEntry struct {
	receiver, method string
	input            any
	outputs          []any
	invoke           func(*OpTable, context.Context, uint64, []byte) ([]any, error)
}

type opResponse struct {
	Output []any  `json:"output"`
	Error  *Error `json:"error,omitempty"`
}
type opOpenInput struct {
	RepositoryVersion int               `json:"repository_version"`
	Ports             map[string]string `json:"ports"`
	Formats           []opFormat        `json:"formats"`
	ClientID          string            `json:"client_id"`
	RedirectURI       string            `json:"redirect_uri"`
	ClientInstanceKey *key.Ref          `json:"client_instance_key"`
}
type opFormat struct {
	ID                            string   `json:"id"`
	Port                          string   `json:"port"`
	TransactionDataHashAlgorithms []string `json:"transaction_data_hash_algorithms"`
}

// Call dispatches a JSON [Request] to the operation on reference. Operation
// failures, including [ErrBusy] as code "busy", are encoded in the JSON
// response alongside any output. The Go error reports a binding failure.
//
// Host callbacks may reenter Call. An overlapping call on the same aggregate
// returns ErrBusy immediately, even for a read or release. This applies across
// aliases and when an Exchange operation also holds its Session. Calls on the
// wallet itself may overlap, but releasing a handle held by an in-flight
// operation returns ErrBusy.
func (t *OpTable) Call(ctx context.Context, reference uint64, op string, data []byte) ([]byte, error) {
	if t == nil || t.ports == nil {
		return nil, fmt.Errorf("%w: abi: port lookup is required", wallet.ErrConfig)
	}
	frame := &opFrame{held: map[*opGuard]bool{}}
	ctx = context.WithValue(ctx, opFrameKey{}, frame)
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for guard := range frame.held {
			guard.inFlight--
		}
	}()

	var request Request
	var values []any
	err := Unmarshal(data, &request)
	if err == nil && len(request.Input) == 0 {
		err = fmt.Errorf("missing input")
	}
	if err != nil {
		err = fmt.Errorf("%w: abi request: %w", credential.ErrMalformed, err)
	} else {
		if request.DeadlineMS != 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, time.UnixMilli(request.DeadlineMS))
			defer cancel()
		}
		if err = ctx.Err(); err == nil {
			switch op {
			case "open":
				var in opOpenInput
				if err = Unmarshal(request.Input, &in); err != nil {
					var fields map[string]jsontext.Value
					if e := Unmarshal(request.Input, &fields); e == nil && fields["issuer_keys"] != nil {
						err = fmt.Errorf("%w: issuer_keys is fixed by the HAIP preset: %w", wallet.ErrConfig, err)
					} else {
						err = fmt.Errorf("%w: open input: %w", wallet.ErrConfig, err)
					}
				} else {
					var ref uint64
					ref, err = t.open(ctx, reference, in)
					if err == nil {
						values = []any{ref}
					}
				}
			case "release":
				var in struct{}
				if err = Unmarshal(request.Input, &in); err == nil {
					err = t.release(reference)
					if err == nil {
						values = []any{}
					}
				} else {
					err = fmt.Errorf("%w: release input: %w", credential.ErrMalformed, err)
				}
			default:
				entry, ok := opEntries[op]
				if !ok {
					err = fmt.Errorf("%w: unknown op %q", credential.ErrMalformed, op)
				} else {
					values, err = entry.invoke(t, ctx, reference, request.Input)
				}
			}
		}
	}
	return Marshal(opResponse{Output: values, Error: NewError(err)})
}

func opObject[T any](t *OpTable, ctx context.Context, ref uint64) (T, error) {
	var zero T
	t.mu.Lock()
	defer t.mu.Unlock()
	value, err := t.objects.Resolve(ref)
	if err != nil {
		return zero, err
	}
	out, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("%w: wrong object type", ErrReference)
	}
	frame := ctx.Value(opFrameKey{}).(*opFrame) //nolint:errcheck // Dispatch installs a frame before invoking operations.
	if err := t.acquire(frame, value); err != nil {
		return zero, err
	}
	if exchange, ok := value.(*oid4vp.Exchange); ok {
		if session, err := exchange.Session(); err == nil && t.guards[session] != nil {
			if err := t.acquire(frame, session); err != nil {
				return zero, err
			}
		}
	}
	return out, nil
}

func opInput[T any](data []byte) (T, error) {
	var v T
	err := Unmarshal(data, &v)
	if err != nil {
		err = fmt.Errorf("%w: abi input: %w", credential.ErrMalformed, err)
	}
	return v, err
}

func (t *OpTable) result(value any) (any, error) {
	switch v := value.(type) {
	case *issuance.Issuance:
		if v == nil {
			return nil, nil
		}
		return t.openObject(v)
	case *presentation.Session:
		if v == nil {
			return nil, nil
		}
		return t.openObject(v)
	case *oid4vci.Flow:
		if v == nil {
			return nil, nil
		}
		return t.openObject(v)
	case *oid4vp.Exchange:
		if v == nil {
			return nil, nil
		}
		return t.openObject(v)
	case credential.Credential:
		if len(v.ParsedCredential().Raw()) == 0 {
			return nil, nil
		}
		return opCredential{v.ID(), v.Record(), v.ParsedCredential(), v.Display()}, nil
	case []credential.Credential:
		out := make([]opCredential, len(v))
		for n, c := range v {
			out[n] = opCredential{c.ID(), c.Record(), c.ParsedCredential(), c.Display()}
		}
		return out, nil
	default:
		return value, nil
	}
}

func (t *OpTable) openObject(value any) (uint64, error) {
	if ref := t.handles[value]; ref != 0 {
		return ref, nil
	}
	ref, err := t.objects.Open(value)
	if err == nil {
		t.handles[value] = ref
		t.guards[value] = &opGuard{}
	}
	return ref, err
}

func (t *OpTable) results(ctx context.Context, values ...any) ([]any, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if frame := ctx.Value(opFrameKey{}).(*opFrame); frame.owner == 0 || frame.owner != t.wallet { //nolint:errcheck // Dispatch installs a frame before producing results.
		return nil, ErrReference
	}
	out := make([]any, len(values))
	for n, v := range values {
		var err error
		out[n], err = t.result(v)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (t *OpTable) release(ref uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	value, err := t.objects.Resolve(ref)
	if err != nil {
		return err
	}
	if t.guards[value].inFlight != 0 {
		return ErrBusy
	}
	if t.wallet == ref {
		t.objects.ReleaseAll()
		t.wallet = 0
		t.handles = nil
		t.guards = nil
		return nil
	}
	if err := t.objects.Release(ref); err != nil {
		return err
	}
	delete(t.handles, value)
	delete(t.guards, value)
	return nil
}

func (t *OpTable) open(ctx context.Context, ref uint64, in opOpenInput) (uint64, error) {
	if in.RepositoryVersion != 2 {
		return 0, fmt.Errorf("%w: repository_version 2 required", credential.ErrSchema)
	}
	if ref != 0 {
		return 0, fmt.Errorf("%w: open requires handle zero", ErrReference)
	}
	t.mu.Lock()
	alreadyOpen := t.wallet != 0
	t.mu.Unlock()
	if alreadyOpen {
		return 0, fmt.Errorf("%w: wallet already open", wallet.ErrConfig)
	}
	for name := range in.Ports {
		switch name {
		case "repository", "keys", "http", "roots", "type_metadata", "key_attester", "wallet_attester", "log":
		default:
			return 0, fmt.Errorf("%w: unknown port %q", wallet.ErrConfig, name)
		}
	}
	lookup := func(name string, required bool) (HostFunc, error) {
		registered, ok := in.Ports[name]
		if !ok && !required {
			return nil, nil
		}
		if registered == "" || t.ports == nil {
			return nil, fmt.Errorf("%w: registered %s required", wallet.ErrConfig, name)
		}
		return t.registeredPort(registered)
	}
	c := haip.Config{
		ClientID: in.ClientID, RedirectURI: in.RedirectURI, ClientInstanceKey: in.ClientInstanceKey,
		Now: t.options.Now, NewID: t.options.NewID, NewToken: t.options.NewToken,
	}
	h, err := lookup("repository", true)
	if err != nil {
		return 0, err
	}
	repositoryHost := h
	c.Repository = NewRepository(h)
	h, err = lookup("keys", true)
	if err != nil {
		return 0, err
	}
	c.Keys = NewKeyStore(h)
	h, err = lookup("http", runtime.GOOS == "wasip1")
	if err != nil {
		return 0, err
	}
	c.HTTPClient = haip.NewHTTPClient()
	if h != nil {
		c.HTTPClient.Transport = NewRoundTripper(h)
	}
	h, err = lookup("roots", false)
	if err != nil {
		return 0, err
	}
	if h != nil {
		c.Roots = NewRootsOfTrust(h)
	}
	h, err = lookup("type_metadata", false)
	if err != nil {
		return 0, err
	}
	if h != nil {
		c.TypeMetadata = NewTypeMetadata(h)
	}
	h, err = lookup("key_attester", false)
	if err != nil {
		return 0, err
	}
	if h != nil {
		c.KeyAttester = NewKeyAttester(h)
	}
	h, err = lookup("wallet_attester", false)
	if err != nil {
		return 0, err
	}
	if h != nil {
		c.WalletAttester = NewWalletAttester(h)
	}
	h, err = lookup("log", false)
	if err != nil {
		return 0, err
	}
	if h != nil {
		c.Logger = slog.New(NewLogSink(h))
	}

	w, vci, vp, err := haip.Preset(c)
	if err != nil {
		return 0, err
	}
	seenFormats := map[string]bool{}
	for _, f := range in.Formats {
		if seenFormats[f.ID] {
			return 0, fmt.Errorf("%w: duplicate format %q", wallet.ErrConfig, f.ID)
		}
		seenFormats[f.ID] = true
		if f.ID == "" || f.Port == "" {
			return 0, fmt.Errorf("%w: format id and port required", wallet.ErrConfig)
		}
		host, e := t.registeredPort(f.Port)
		if e != nil {
			return 0, e
		}
		format := NewFormat(host, f.ID)
		if len(f.TransactionDataHashAlgorithms) > 0 {
			format = opTransactionFormat{Format: format, algorithms: append([]string(nil), f.TransactionDataHashAlgorithms...)}
		}
		found := false
		for n, current := range w.Formats {
			if current.ID() == f.ID {
				w.Formats[n] = format
				found = true
			}
		}
		if !found {
			return 0, fmt.Errorf("%w: format %q is outside the fixed HAIP preset", wallet.ErrConfig, f.ID)
		}
	}
	built, err := wallet.New(w)
	if err != nil {
		return 0, err
	}
	vciClient, err := oid4vci.NewWithIssuances(built.Issuances(), c.HTTPClient, vci)
	if err != nil {
		return 0, err
	}
	vpClient, err := oid4vp.NewWithPresentations(built.Presentations(), c.HTTPClient, vp)
	if err != nil {
		return 0, err
	}
	if err := (repositoryProxy{host: repositoryHost}).capabilities(ctx); err != nil {
		return 0, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wallet != 0 {
		return 0, fmt.Errorf("%w: wallet already open", wallet.ErrConfig)
	}
	t.handles = map[any]uint64{}
	t.guards = map[any]*opGuard{}
	t.wallet, err = t.openObject(&opWallet{built, vciClient, vpClient})
	return t.wallet, err
}

type opTransactionFormat struct {
	wallet.Format
	algorithms []string
}

func (f opTransactionFormat) TransactionDataHashAlgorithms() []string {
	return append([]string(nil), f.algorithms...)
}

func opReason(reason *Error) error {
	if reason == nil {
		return nil
	}
	return reason
}

func opResults(t *OpTable, ctx context.Context, cause error, values ...any) ([]any, error) {
	out, err := t.results(ctx, values...)
	if err != nil {
		return out, fmt.Errorf("abi results: %w", errors.Join(cause, err))
	}
	return out, cause
}

// OpCallFunc invokes a binding's wallet_call byte entry point.
type OpCallFunc func(ctx context.Context, reference uint64, op string, request []byte) ([]byte, error)

func (t *OpTable) registeredPort(name string) (HostFunc, error) {
	if name == "" || t.ports == nil {
		return nil, fmt.Errorf("%w: registered port name required", wallet.ErrConfig)
	}
	host, err := t.ports(name)
	if err != nil {
		return nil, fmt.Errorf("%w: registered port %s: %w", wallet.ErrConfig, name, err)
	}
	if host == nil {
		return nil, fmt.Errorf("%w: nil registered port %s", wallet.ErrConfig, name)
	}
	return host, nil
}
