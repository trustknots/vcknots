package issuance

// Batch carries one Credential Response and its optional opaque grant.
type Batch struct {
	// Admission names the admission whose response carried the batch; it must
	// match the receiving Issuance's admission, and is nil on the legacy path.
	Admission                *AdmissionRef `json:",omitempty"`
	Format                   string
	CredentialIdentifier     string
	Credentials              [][]byte
	Grant                    []byte
	GrantID                  string
	GrantKeyID               string
	GrantClientInstanceKeyID string `json:",omitempty"`
	// GrantKeyFlow names the flow that allocated the grant keys, so the
	// stored grant adopts only that flow's allocations.
	GrantKeyFlow     string `json:",omitempty"`
	GrantJoinVersion uint64
	ConfigurationID  string
}
