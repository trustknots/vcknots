package issuance

// Batch carries one Credential Response and its optional opaque grant.
type Batch struct {
	Format               string
	CredentialIdentifier string
	Credentials          [][]byte
	Grant                []byte
	GrantID              string
	GrantKeyID           string
	GrantJoinVersion     uint64
	ConfigurationID      string
}
