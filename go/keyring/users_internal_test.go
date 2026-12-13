package keyring

// authenticatable gives a user type made up for a test the methods
// auth.Authenticatable asks for, for the tests that never sign it in.
type authenticatable struct{}

func (authenticatable) AuthIdentifier() string    { return "" }
func (authenticatable) AuthPassword() string      { return "" }
func (authenticatable) AuthRememberToken() string { return "" }
