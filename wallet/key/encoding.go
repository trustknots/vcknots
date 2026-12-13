package key

import "fmt"

var useNames = map[Use]string{UseCredentialBinding: "credential_binding", UseDPoP: "dpop", UseClientInstance: "client_instance"}

var usesByName = func() map[string]Use {
	values := make(map[string]Use, len(useNames))
	for value, name := range useNames {
		values[name] = value
	}
	return values
}()

// MarshalText encodes u as its wire name.
func (u Use) MarshalText() ([]byte, error) {
	name, ok := useNames[u]
	if !ok {
		return nil, fmt.Errorf("key: unknown Use %v", u)
	}
	return []byte(name), nil
}

// UnmarshalText decodes a defined key use name.
func (u *Use) UnmarshalText(b []byte) error {
	value, ok := usesByName[string(b)]
	if !ok {
		return fmt.Errorf("key: unknown Use %q", b)
	}
	*u = value
	return nil
}
