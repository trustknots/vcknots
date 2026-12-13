//go:build vcknots_admission_candidate

package abi

import (
	"context"
	"encoding/json/jsontext"
	"fmt"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/issuance"
)

type opCandidateOpenInput struct {
	opOpenInput
	BatchSize jsontext.Value `json:"batch_size"`
}

func (t *OpTable) decodeOpen(data []byte) (opOpenInput, error) {
	var fields map[string]jsontext.Value
	var version string
	if t.candidate == "" || Unmarshal(data, &fields) != nil ||
		Unmarshal(fields["repository_version"], &version) != nil || version != t.candidate {
		var in opOpenInput
		err := Unmarshal(data, &in)
		return in, err
	}

	var in opCandidateOpenInput
	if err := Unmarshal(data, &in); err != nil {
		return opOpenInput{}, err
	}
	if in.BatchSize != nil {
		if err := Unmarshal(in.BatchSize, &in.batchSize); err != nil {
			return opOpenInput{}, fmt.Errorf("batch_size: %w", err)
		}
		if in.batchSize <= 0 {
			return opOpenInput{}, fmt.Errorf("batch_size must be a positive integer")
		}
	}
	return in.opOpenInput, nil
}

type opReceiveIssuedBatchAdmittedInput struct {
	Issuance  uint64           `json:"issuance"`
	Admission wireAdmissionRef `json:"admission"`
	Batch     wallet.Batch     `json:"batch"`
}

type requiredOpReceiveIssuedBatchAdmittedInput opReceiveIssuedBatchAdmittedInput

func receiveIssuedBatchAdmitted(t *OpTable, ctx context.Context, w *opWallet, in opReceiveIssuedBatchAdmittedInput) ([]any, error) {
	ref, err := admissionOf(in.Admission)
	if err != nil {
		return nil, err
	}
	is, err := opObject[*issuance.Issuance](t, ctx, in.Issuance)
	if err != nil {
		return nil, err
	}
	admitted, ok := is.Admission()
	if !ok || admitted.Ref != ref {
		return nil, fmt.Errorf("%w: batch admission does not match issuance", issuance.ErrMalformed)
	}
	in.Batch.Admission = &ref
	out, err := w.wallet.Issuances().ReceiveIssuedBatch(ctx, is, in.Batch)
	return opResults(t, ctx, err, out)
}
