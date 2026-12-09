package vcdmstatus_test

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/trustknots/vcknots/wallet"
	"github.com/trustknots/vcknots/wallet/credential"
	"github.com/trustknots/vcknots/wallet/format/jwtvc"
	"github.com/trustknots/vcknots/wallet/format/ldpvc"
	"github.com/trustknots/vcknots/wallet/format/vcdmstatus"
)

// A host adds its own credentialStatus entry type next to the Bitstring default.
// Pair it with a Wallet StatusResolver whose Mechanism is "example-list".
func Example() {
	const ns = "https://status.example/ns#"
	registry, err := vcdmstatus.NewRegistry(vcdmstatus.Bitstring(), vcdmstatus.Codec{
		Types: []string{ns + "ExampleStatusEntry"},
		Decode: func(entry map[string]any) (credential.StatusReference, error) {
			list, listOK := entry[ns+"list"].(string)
			text, indexOK := entry[ns+"index"].(string)
			if !listOK || !indexOK {
				return credential.StatusReference{}, errors.New("list and index must be strings")
			}
			index, err := strconv.Atoi(text)
			return credential.StatusReference{Mechanism: "example-list", URI: list, Index: index}, err
		},
	})
	if err != nil {
		panic(err)
	}
	options := wallet.Options{Formats: []wallet.Format{jwtvc.Format{Status: registry}, ldpvc.Format{Status: registry}}}
	for _, f := range options.Formats {
		fmt.Println(f.ID())
	}
	// Output:
	// jwt_vc_json
	// ldp_vc
}
