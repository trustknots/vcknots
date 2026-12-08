// Package dcqlsyntax validates protocol syntax on translated credential queries.
package dcqlsyntax

import (
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/presentation"
)

// Validate checks identifiers and format-specific metadata and paths required by DCQL.
func Validate(q presentation.Query) error {
	for _, c := range q.Credentials {
		if !isDCQLID(c.ID) {
			return fmt.Errorf("credential query id %q is malformed", c.ID)
		}
		if c.Format == "mso_mdoc" {
			doctype := c.Meta["doctype_value"]
			if len(doctype) != 1 || len(doctype[0]) != 1 || doctype[0][0] == "" {
				return fmt.Errorf("credential query %q requires one non-empty doctype_value (OpenID4VP B.2.3)", c.ID)
			}
		}
		for _, claim := range c.Claims {
			if (claim.ID != "" || c.ClaimSets != nil) && !isDCQLID(claim.ID) {
				return fmt.Errorf("credential query %q claim id %q is malformed", c.ID, claim.ID)
			}
			if c.Format == "mso_mdoc" && !isMdocPath(claim.Path) {
				return fmt.Errorf("credential query %q claim path %v is not a namespace and a data element (OpenID4VP §7.2.1)", c.ID, claim.Path)
			}
		}
	}
	return nil
}

func isMdocPath(p credential.ClaimPath) bool {
	if len(p) != 2 {
		return false
	}
	_, namespace := p[0].(string)
	_, element := p[1].(string)
	return namespace && element
}

// isDCQLID reports whether id is a non-empty string of alphanumerics, '_' and '-' (OpenID4VP §6.1).
func isDCQLID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
