package wasm

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const tableElementLimit = 4096

func validateModule(module []byte) error {
	if len(module) < 8 {
		return fmt.Errorf("wasm: truncated module header")
	}
	for remaining := module[8:]; len(remaining) > 0; {
		id := remaining[0]
		remaining = remaining[1:]
		reader := bytes.NewReader(remaining)
		size, err := binary.ReadUvarint(reader)
		if err != nil {
			return fmt.Errorf("wasm: decode section size: %w", err)
		}
		if size > uint64(reader.Len()) {
			return fmt.Errorf("wasm: section exceeds module bytes")
		}
		prefix := len(remaining) - reader.Len()
		section := bytes.NewReader(remaining[prefix : prefix+int(size)])
		remaining = remaining[prefix+int(size):]
		switch id {
		case 2:
			count, err := binary.ReadUvarint(section)
			if err != nil {
				return fmt.Errorf("wasm: decode imports: %w", err)
			}
			if count != 0 {
				return fmt.Errorf("wasm: plugin imports are forbidden")
			}
		case 4:
			count, err := binary.ReadUvarint(section)
			if err != nil {
				return fmt.Errorf("wasm: decode table count: %w", err)
			}
			if count > 1 {
				return fmt.Errorf("wasm: plugin has more than one table")
			}
			for range count {
				if _, err := section.ReadByte(); err != nil {
					return fmt.Errorf("wasm: decode table type: %w", err)
				}
				flags, err := binary.ReadUvarint(section)
				if err != nil {
					return fmt.Errorf("wasm: decode table limits: %w", err)
				}
				if flags != 1 {
					return fmt.Errorf("wasm: table needs an explicit maximum")
				}
				minimum, err := binary.ReadUvarint(section)
				if err != nil {
					return fmt.Errorf("wasm: decode table minimum: %w", err)
				}
				maximum, err := binary.ReadUvarint(section)
				if err != nil {
					return fmt.Errorf("wasm: decode table maximum: %w", err)
				}
				if minimum > maximum || maximum > tableElementLimit {
					return fmt.Errorf("wasm: table exceeds %d elements", tableElementLimit)
				}
			}
			if section.Len() != 0 {
				return fmt.Errorf("wasm: trailing table bytes")
			}
		}
	}
	return nil
}
