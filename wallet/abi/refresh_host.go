package abi

import (
	"context"
	"encoding/json/jsontext"
	"fmt"

	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/storage"
)

const refreshMembersMethod = "repository.lookup_grant_members"

type refreshMembersOutput struct {
	OK      bool                `json:"ok"`
	Grant   *storage.Grant      `json:"grant,omitempty"`
	Records []credential.Record `json:"records,omitempty"`
}

func serveRefreshMembers(ctx context.Context, repo hostRepository, input []byte) (any, error) {
	var request grantDataset
	if err := decodeAdmission(input, &request); err != nil {
		return nil, err
	}
	if err := storage.ValidateID(string(request.Dataset)); err != nil {
		return nil, err
	}
	reader, ok := repo.(interface {
		LookupGrantMembers(context.Context, credential.DatasetID) (storage.Grant, []credential.Record, bool, error)
	})
	if !ok {
		return nil, fmt.Errorf("%w: the host Repository cannot capture refresh members", credential.ErrSchema)
	}
	grant, records, found, err := reader.LookupGrantMembers(ctx, request.Dataset)
	out := refreshMembersOutput{OK: found}
	if found {
		out.Grant, out.Records = &grant, records
	}
	return out, err
}

func (p *admissionRepository) LookupGrantMembers(ctx context.Context, dataset credential.DatasetID) (storage.Grant, []credential.Record, bool, error) {
	if err := storage.ValidateID(string(dataset)); err != nil {
		return storage.Grant{}, nil, false, err
	}
	var raw jsontext.Value
	if err := p.decide(ctx, func() error {
		return p.wire.call(ctx, p.host, refreshMembersMethod, grantDataset{Dataset: dataset}, &raw)
	}); err != nil {
		return storage.Grant{}, nil, false, err
	}
	out, err := decodeRefreshMembers(raw, dataset)
	if err != nil || !out.OK {
		return storage.Grant{}, nil, false, err
	}
	return *out.Grant, out.Records, true, nil
}

func decodeRefreshMembers(raw jsontext.Value, dataset credential.DatasetID) (refreshMembersOutput, error) {
	var out refreshMembersOutput
	members, err := requiredMembers(raw, "ok")
	if err != nil {
		return out, fmt.Errorf("%w: refresh capture: %w", credential.ErrMalformed, err)
	}
	if err := decodeAdmission(raw, &out); err != nil {
		return out, err
	}
	if !out.OK {
		if members["grant"] != nil || members["records"] != nil {
			return out, fmt.Errorf("%w: absent refresh capture carries a grant or records", credential.ErrMalformed)
		}
		return out, nil
	}
	grant, err := requiredMembers(members["grant"], "id", "key_id", "datasets", "value", "version")
	if err != nil {
		return out, fmt.Errorf("%w: refresh capture grant: %w", credential.ErrMalformed, err)
	}
	if key, present := grant["client_instance_key_id"]; present && key.Kind() != '"' {
		return out, fmt.Errorf("%w: refresh capture client_instance_key_id must be a string", credential.ErrMalformed)
	}
	return out, out.validateDataset(dataset)
}

func (out refreshMembersOutput) validateDataset(dataset credential.DatasetID) error {
	grant := out.Grant
	if err := storage.ValidateGrantUpdate(storage.GrantUpdate{ID: grant.ID, Expect: grant.Version, ExpectDatasets: grant.Datasets, Value: grant.Value}); err != nil {
		return fmt.Errorf("%w: refresh capture grant: %w", credential.ErrMalformed, err)
	}
	for _, keyID := range []string{grant.KeyID, grant.ClientInstanceKeyID} {
		if keyID != "" {
			if err := storage.ValidateID(keyID); err != nil {
				return err
			}
		}
	}

	members := make(map[credential.DatasetID]bool, len(grant.Datasets))
	for _, member := range grant.Datasets {
		members[member] = false
	}
	if _, ok := members[dataset]; !ok {
		return fmt.Errorf("%w: refresh capture grant omits the requested Dataset", credential.ErrMalformed)
	}
	var previous credential.ID
	for _, record := range out.Records {
		if record.Schema != credential.RecordSchema {
			return fmt.Errorf("%w: refresh capture record schema %d", credential.ErrSchema, record.Schema)
		}
		if record.AddedVersion == 0 || record.AddedVersion > record.Version {
			return fmt.Errorf("%w: refresh capture record versions", credential.ErrMalformed)
		}
		id := credential.IDFromRaw(record.Raw)
		if len(record.Raw) == 0 || string(id) != record.Verification.RawDigest {
			return fmt.Errorf("%w: refresh capture credential digest", credential.ErrMalformed)
		}
		if id <= previous {
			return fmt.Errorf("%w: refresh capture records are outside strict credential ID order", credential.ErrMalformed)
		}
		previous = id
		if _, ok := members[record.Dataset]; !ok {
			return fmt.Errorf("%w: unrelated refresh record", credential.ErrMalformed)
		}
		members[record.Dataset] = true
	}
	for _, seen := range members {
		if !seen {
			return fmt.Errorf("%w: refresh member has no records", storage.ErrConflict)
		}
	}
	return nil
}
