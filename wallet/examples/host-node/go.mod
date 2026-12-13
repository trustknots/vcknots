module github.com/trustknots/vcknots/wallet/examples/host-node

go 1.27.3

require (
	github.com/trustknots/vcknots/wallet v0.0.0
	pgregory.net/rapid v1.3.0
)

require (
	github.com/btcsuite/btcd/address/v2 v2.0.1 // indirect
	github.com/cayleygraph/quad v1.3.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/piprate/json-gold v0.8.0 // indirect
	github.com/pquerna/cachecontrol v0.2.0 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	github.com/veraison/go-cose v1.3.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.etcd.io/bbolt v1.5.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/trustknots/vcknots/wallet => ../..
