package sdk

// ValidateForTest checks a plugin with its defaults filled in, as Run does.
func ValidateForTest(p Plugin) error { return p.effective().validate() }
