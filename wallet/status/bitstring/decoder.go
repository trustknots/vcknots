package bitstring

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const maxInflatedBytes = 1 << 20

func decode(encoded string, size, index int) (int, error) {
	if size < 1 || index < 0 {
		return 0, errors.New("bitstring: invalid size or index")
	}
	if !strings.HasPrefix(encoded, "u") || strings.ContainsAny(encoded, "\r\n") {
		return 0, errors.New("bitstring: encodedList must use multibase base64url without padding")
	}
	compressed, err := base64.RawURLEncoding.Strict().DecodeString(encoded[1:])
	if err != nil {
		return 0, fmt.Errorf("bitstring: base64url: %w", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return 0, fmt.Errorf("bitstring: gzip: %w", err)
	}
	defer reader.Close() //nolint:errcheck // The in-memory reader reports decompression errors during ReadAll.
	list, err := io.ReadAll(io.LimitReader(reader, maxInflatedBytes+1))
	if err != nil {
		return 0, fmt.Errorf("bitstring: inflate: %w", err)
	}
	if len(list) > maxInflatedBytes {
		return 0, errors.New("bitstring: inflated list exceeds 1 MiB")
	}
	entries := len(list) * 8 / size
	if entries < 131072 {
		return 0, errors.New("bitstring: list requires at least 131072 entries")
	}
	if index >= entries {
		return 0, errors.New("bitstring: index out of range")
	}
	value := 0
	for position := index * size; position < (index+1)*size; position++ {
		bit := int((list[position/8] >> (7 - position%8)) & 1)
		if value > (math.MaxInt-bit)/2 {
			return 0, errors.New("bitstring: status value exceeds int range")
		}
		value = value*2 + bit
	}
	return value, nil
}
