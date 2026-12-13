package credential

import (
	"bytes"
	"maps"
	"slices"
)

// The clones below keep a Credential's values unshared with Accept's and Restore's
// callers and with whoever reads them back, so its invariants hold after construction.

// Clone returns a copy with an independent status message mapping.
func (r StatusReference) Clone() StatusReference {
	r.Messages = slices.Clone(r.Messages)
	return r
}

func cloneStatusChecks(checks []StatusCheck) []StatusCheck {
	checks = slices.Clone(checks)
	for i := range checks {
		checks[i].Reference = checks[i].Reference.Clone()
	}
	return checks
}

// Clone returns a copy with independent candidate slices, SANs and authorities.
func (k ResolvedKeys) Clone() ResolvedKeys {
	k.Identity.DNSNames = slices.Clone(k.Identity.DNSNames)
	k.Identity.URIs = slices.Clone(k.Identity.URIs)
	k.Candidates = slices.Clone(k.Candidates)
	k.CandidateIDs = slices.Clone(k.CandidateIDs)
	k.Authorities = cloneSets(k.Authorities)
	return k
}

func (r ParsedCredential) clone() ParsedCredential {
	r.raw = bytes.Clone(r.raw)
	r.Types = slices.Clone(r.Types)
	r.Meta = cloneMeta(r.Meta)
	if r.Claims != nil {
		r.Claims = cloneObject(r.Claims)
	}
	r.Disclosure.Items = slices.Clone(r.Disclosure.Items)
	for i, item := range r.Disclosure.Items {
		r.Disclosure.Items[i] = DisclosableClaim{Path: item.Path.clone(), Requires: clonePaths(item.Requires)}
	}
	r.Disclosure.Mandatory = clonePaths(r.Disclosure.Mandatory)
	if r.KeyBinding != nil {
		kb := *r.KeyBinding
		r.KeyBinding = &kb
	}
	r.StatusReferences = slices.Clone(r.StatusReferences)
	for i := range r.StatusReferences {
		r.StatusReferences[i] = r.StatusReferences[i].Clone()
	}
	r.KeyLocators = slices.Clone(r.KeyLocators)
	for i := range r.KeyLocators {
		r.KeyLocators[i].X5C = cloneBytes(r.KeyLocators[i].X5C)
	}
	return r
}

func (v Verification) clone() Verification {
	v.Issuer.DNSNames = slices.Clone(v.Issuer.DNSNames)
	v.Issuer.URIs = slices.Clone(v.Issuer.URIs)
	v.Authorities = cloneSets(v.Authorities)
	v.Meta = cloneMeta(v.Meta)
	v.Display = slices.Clone(v.Display)
	v.ClaimDisplay = cloneClaimDisplay(v.ClaimDisplay)
	return v
}

func (s IssuanceSnapshot) clone() IssuanceSnapshot {
	s.Display = slices.Clone(s.Display)
	s.ClaimDisplay = cloneClaimDisplay(s.ClaimDisplay)
	return s
}

func (p ClaimPath) clone() ClaimPath { return slices.Clone(p) }

func clonePaths(ps []ClaimPath) []ClaimPath {
	if ps == nil {
		return nil
	}
	out := make([]ClaimPath, len(ps))
	for i, p := range ps {
		out[i] = p.clone()
	}
	return out
}

func cloneClaimDisplay(ds []ClaimDisplay) []ClaimDisplay {
	ds = slices.Clone(ds)
	for i := range ds {
		ds[i].Path = ds[i].Path.clone()
	}
	return ds
}

func cloneBytes(bs [][]byte) [][]byte {
	if bs == nil {
		return nil
	}
	out := make([][]byte, len(bs))
	for i, b := range bs {
		out[i] = bytes.Clone(b)
	}
	return out
}

func cloneSets(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := maps.Clone(m)
	for k, v := range out {
		out[k] = slices.Clone(v)
	}
	return out
}

func cloneMeta(m map[string][][]string) map[string][][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][][]string, len(m))
	for k, sets := range m {
		cs := make([][]string, len(sets))
		for i, s := range sets {
			cs[i] = slices.Clone(s)
		}
		out[k] = cs
	}
	return out
}

func cloneObject(object map[string]any) map[string]any {
	out := make(map[string]any, len(object))
	for name, value := range object {
		out[name] = cloneAny(value)
	}
	return out
}

// cloneAny copies a JSON-shaped tree; other values are shared.
func cloneAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneObject(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = cloneAny(e)
		}
		return out
	}
	return v
}
