module github.com/trustknots/vcknots/wallet/examples/conformance_sdjwt

go 1.27.3

require (
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/stretchr/testify v1.12.1
	github.com/trustknots/vcknots/wallet v0.0.0
	go.etcd.io/bbolt v1.5.0
)

require (
	github.com/btcsuite/btcd/address/v2 v2.0.1 // indirect
	github.com/cayleygraph/quad v1.3.0 // indirect
	github.com/piprate/json-gold v0.8.0 // indirect
	github.com/pquerna/cachecontrol v0.2.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/trustknots/vcknots/wallet => ../..
