package contract_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/abi"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/issuance"
)

// The ordinary ABI keeps its issuance record: a legacy record round-trips unchanged,
// an admitted record does not cross, and a payload naming an admission is
// refused rather than silently stripped.
func TestIssuanceRecordWireCarriesNoAdmission(t *testing.T) {
	is, err := issuance.Begin("child-1", "https://issuer.example", nil, credential.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	request := wallet.IssuanceEndRequest{Record: is.Record(), Mode: issuance.EndModeFail, HasCause: true}
	data, err := abi.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("Admission")) {
		t.Fatalf("legacy record wire = %s", data)
	}
	var decoded wallet.IssuanceEndRequest
	if err := abi.Unmarshal(data, &decoded); err != nil || decoded.Record.Admission != nil || decoded.Record.ID != "child-1" {
		t.Fatalf("decoded = %+v, %v", decoded, err)
	}

	admitted, err := issuance.BeginAdmitted("child-2", "https://issuer.example", nil, credential.Policy{}, issuance.Admitted{
		Ref:      issuance.AdmissionRef{Namespace: "0123456789abcdef0123456789abcdef", ID: issuance.AdmissionID(1)},
		Deadline: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := abi.Marshal(wallet.IssuanceEndRequest{Record: admitted.Record(), Mode: issuance.EndModeFail, HasCause: true}); !errors.Is(err, wallet.ErrConfig) {
		t.Fatalf("admitted record on the ordinary wire = %v", err)
	}
	named := bytes.Replace(data, []byte(`"version"`), []byte(`"Admission":{"Ref":{"Namespace":"0123456789abcdef0123456789abcdef","ID":"a/1"},"Deadline":"2030-01-01T00:00:00Z"},"version"`), 1)
	if err := abi.Unmarshal(named, &decoded); err == nil {
		t.Fatalf("an ordinary record naming an admission decoded as %+v", decoded.Record)
	}
}
