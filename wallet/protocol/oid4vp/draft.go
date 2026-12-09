package oid4vp

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet/presentation"
)

func refuseDraft[V any](params map[string]V) error {
	for _, name := range []string{"presentation_definition", "presentation_definition_uri", "client_id_scheme"} {
		if _, ok := params[name]; ok {
			return fmt.Errorf("%w: oid4vp: draft parameter %q", presentation.ErrMalformed, name)
		}
	}
	return nil
}
