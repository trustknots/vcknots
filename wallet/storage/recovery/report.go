//go:build !wasip1

package recovery

import "github.com/trustknots/vcknots/wallet/credential"

// Row describes one historical row without credential or public-key bytes.
type Row struct {
	ID             credential.ID `json:"id"`
	Format         string        `json:"format"`
	BoundKey       string        `json:"bound_key"`
	Classification string        `json:"classification"`
	Reason         string        `json:"reason"`
	RawDigest      string        `json:"raw_digest"`
	PayloadDigest  string        `json:"payload_digest"`
}

// Bucket accounts for the exact physical source bucket, including its sequence.
type Bucket struct {
	Name     string `json:"name"`
	Count    int    `json:"count"`
	SHA256   string `json:"sha256"`
	Sequence uint64 `json:"sequence"`
}

// Receipt retains the exact validated historical receipt bytes for diagnostics only.
// It is never activated in the recovered store.
type Receipt struct {
	Key   string `json:"key"`
	Bytes []byte `json:"bytes"`
}

// Report is diagnostic information, never authority for a later write.
// Reports omit raw credentials, public JWKs and opaque grants.
type Report struct {
	ImageSHA256        string    `json:"image_sha256"`
	ImageBytes         int64     `json:"image_bytes"`
	Schema             string    `json:"schema"`
	Namespace          string    `json:"namespace"`
	StoreVersion       uint64    `json:"store_version"`
	Complete           bool      `json:"complete"`
	SourceInvalid      bool      `json:"source_invalid"`
	Reason             string    `json:"reason"`
	Rows               []Row     `json:"rows"`
	Total              int       `json:"total"`
	Convertible        int       `json:"convertible"`
	Blocked            int       `json:"blocked"`
	Buckets            []Bucket  `json:"buckets"`
	SourceReceipts     []Receipt `json:"source_receipts"`
	ReceiptDisposition string    `json:"receipt_disposition"`
	TargetNamespace    string    `json:"target_namespace"`
	TargetBuckets      []Bucket  `json:"target_buckets"`
	Publication        string    `json:"publication"`
	AllowedChanges     []string  `json:"allowed_changes"`
}
