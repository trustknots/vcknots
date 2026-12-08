package credential

// DIDReference returns the VerificationMethod, or KeyID when no method is present.
func (l KeyLocator) DIDReference() string {
	if l.VerificationMethod != "" {
		return l.VerificationMethod
	}
	return l.KeyID
}
