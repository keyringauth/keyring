// Package policies is what the policy tests (contract/tests/policies.test.ts)
// need, as the PHP contract app has it: a policy that only users with
// certain names notice, a pipeline step of the app's own, and who may sign
// in at all.
package policies

import (
	"context"
	"strings"

	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// Policy is the policy, by the user's name: someone whose name starts with
// "Trusting" signs in with the password alone on a device they trust, and
// someone whose name starts with "Wary" with the password alone unless the
// new_device signal found something. Everyone else has the default.
func Policy(ctx context.Context, user *models.User, attempt keyring.Attempt) keyring.Requirement {
	if strings.HasPrefix(user.Name, "Trusting") && attempt.Device() != nil && attempt.Device().IsTrusted(ctx) {
		return keyring.AAL1.Requirement()
	}

	if strings.HasPrefix(user.Name, "Wary") {
		if attempt.Risk.Has("new_device") {
			return keyring.AAL2.Requirement().IfEnrolled()
		}

		return keyring.AAL1.Requirement()
	}

	return keyring.AAL2.Requirement().IfEnrolled()
}

// AllowSignIn is who may sign in at all: anyone whose name doesn't start
// with "Banished".
func AllowSignIn(_ context.Context, user *models.User) bool {
	return !strings.HasPrefix(user.Name, "Banished")
}

// AllowPasswords is who may have a password: anyone whose name doesn't
// start with "Keyless". The name hook renames a user, so a test turns it
// off and on again.
func AllowPasswords(_ context.Context, user *models.User) bool {
	return !strings.HasPrefix(user.Name, "Keyless")
}

// Pipeline puts RefuseBlocked after the step that notes the device.
func Pipeline(steps keyring.Steps[models.User]) keyring.Steps[models.User] {
	return steps.After(keyring.StepResolveDevice, RefuseBlocked{})
}

// RefuseBlocked refuses to sign in anyone whose name starts with "Blocked",
// as a wrong password is refused: a pipeline step of the app's own.
type RefuseBlocked struct{}

// Handle refuses a sign in by someone whose name starts with "Blocked".
func (RefuseBlocked) Handle(_ *web.Request, c *keyring.StepContext[models.User]) error {
	if c.Attempt.Purpose == keyring.PurposeLogin && strings.HasPrefix(c.User.Name, "Blocked") {
		c.Fail()
	}

	return nil
}
