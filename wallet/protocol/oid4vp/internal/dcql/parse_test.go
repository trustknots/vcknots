package dcql_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/trustknots/vcknots/wallet/presentation"
	"github.com/trustknots/vcknots/wallet/protocol/oid4vp/internal/dcql"
)

func TestDCQLEmptyClaimSetRequestsOnlyMandatoryClaims(t *testing.T) {
	raw := []byte(`{"credentials":[{"id":"sd","format":"dc+sd-jwt","meta":{},"claims":[{"id":"name","path":["name"]}],"claim_sets":[[]]}]}`)
	q, err := dcql.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(q.Credentials[0].ClaimSets, [][]string{{}}) {
		t.Fatalf("empty claim set lost: %v", q.Credentials[0].ClaimSets)
	}
}

func TestDCQLMdocClaimPath(t *testing.T) {
	for _, tc := range []struct {
		path  string
		valid bool
	}{
		{`["namespace","element"]`, true},
		{`["namespace"]`, false},
		{`["namespace",0]`, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			raw := `{"credentials":[{"id":"mdoc","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"},"claims":[{"path":` + tc.path + ` }]}]}`
			_, err := dcql.Parse([]byte(raw))
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("parse DCQL: %v, valid path = %t", err, tc.valid)
			}
		})
	}
}

func TestDCQLMdocRequiresDocType(t *testing.T) {
	for _, meta := range []string{`{}`, `{"doctype_value":null}`, `{"doctype_value":""}`, `{"doctype_value":["example.mdoc"]}`} {
		t.Run(meta, func(t *testing.T) {
			raw := `{"credentials":[{"id":"mdoc","format":"mso_mdoc","meta":` + meta + `}]}`
			if _, err := dcql.Parse([]byte(raw)); !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("invalid document type: %v", err)
			}
		})
	}
}

func TestDCQLRefusesMalformedIDs(t *testing.T) {
	for _, raw := range []string{
		`{"credentials":[{"id":"bad id","format":"dc+sd-jwt"}]}`,
		`{"credentials":[{"id":"ok","format":"dc+sd-jwt","claims":[{"id":"bad id","path":["name"]}]}]}`,
	} {
		if _, err := dcql.Parse([]byte(raw)); !errors.Is(err, presentation.ErrMalformed) {
			t.Fatalf("expected malformed query for %s, got %v", raw, err)
		}
	}
}

func FuzzDCQL(f *testing.F) {
	f.Add([]byte(`{"credentials":[{"id":"a","format":"dc+sd-jwt","claims":[{"path":["name",0,null]}]}]}`))
	f.Add([]byte(`{"credentials":[{"claims":[{"path":[-1]}]}]}`))
	f.Add([]byte(`{"credentials":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		query, err := dcql.Parse(raw)
		if err != nil {
			if !errors.Is(err, presentation.ErrMalformed) {
				t.Fatalf("unclassified DCQL error: %v", err)
			}
			return
		}
		if len(query.Credentials) == 0 {
			t.Fatal("empty credentials accepted")
		}
		for _, credential := range query.Credentials {
			for _, claim := range credential.Claims {
				for _, part := range claim.Path {
					switch v := part.(type) {
					case nil, string:
					case int:
						if v < 0 {
							t.Fatal("negative DCQL index accepted")
						}
					default:
						t.Fatalf("DCQL path type %T", part)
					}
				}
			}
		}
	})
}
