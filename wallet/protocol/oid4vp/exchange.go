package oid4vp

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Exchange tracks one authorization request and its holder consent session.
// A restored Exchange has no session until its request is processed again.
type Exchange struct {
	client   *Client
	request  request
	session  *presentation.Session
	sent     bool
	restored *checkpoint
}

// Session returns the consent session, which may be decline-only. A restored
// Exchange without a session returns [presentation.ErrUnauthenticated].
func (e *Exchange) Session() (*presentation.Session, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	if e.session == nil {
		return nil, fmt.Errorf("%w: oid4vp: authenticate the request first", presentation.ErrUnauthenticated)
	}
	return e.session, nil
}

func (e *Exchange) validate() error {
	if e == nil || e.client == nil {
		return fmt.Errorf("%w: oid4vp: exchange was not constructed", wallet.ErrConfig)
	}
	return nil
}
