package sdjwtvc

import "context"

// TypeMetadata fetches a vct or extends document whose integrity the Format verifies.
type TypeMetadata interface {
	Fetch(ctx context.Context, uri string) ([]byte, error)
}
