package keyring

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

// Protected attributes, as the PHP package's ProtectedAttributes: the
// user's attributes that may only change through Keyring's flows. The
// password once Keyring changes passwords (Features.UpdatePasswords), the
// address once it changes addresses (Features.EmailChanges), and any the
// application lists in [Config.Protected].
//
// The PHP package checks every save of the user model, on Eloquent's
// updating event. Laravel for Go's models have an Updating hook instead, which
// the application's user model implements by calling [Keyring.GuardChanges]
// with the columns the save writes:
//
//	func (u *User) Updating(ctx context.Context, values db.Values) error {
//		return keyring.From[User](ctx).GuardChanges(ctx, u, values)
//	}
//
// Register refuses a user type without an Updating hook while any
// attribute is protected, unless [Config.GuardChangesManually] says the
// application calls GuardChanges itself, for users that aren't Laravel for Go
// models. GuardChanges refuses, outside Keyring's flows, a change to any
// protected attribute among the values, and, in any flow, an address held
// for someone else (see [Keyring.AddressReserved]). A save that doesn't go
// through the model (db.Table) calls it the same way. Keyring's flows run
// the application's actions (a new password) inside a flow that lets them
// through: the context they're given carries it. For trusted admin
// tooling, such as a support agent fixing an address,
// [Keyring.WithoutProtection] lets a change through, announced with
// [ProtectionBypassed] and logged first.

// passwordAttribute is the password's attribute, as the PHP package's
// getAuthPasswordName() has it by default.
const passwordAttribute = "password"

// protectionFlows is the context key the Keyring flows running now are
// kept under, innermost last: each lists the attributes it may change, or
// nil for all of them.
type protectionFlows struct{}

// changingProtected is ctx for a Keyring flow allowed to change protected
// attributes: those listed, or all of them with none listed, as the PHP
// package's ProtectedAttributes::changing().
func changingProtected(ctx context.Context, only ...string) context.Context {
	flows, _ := ctx.Value(protectionFlows{}).([][]string)
	allowed := []string(nil)
	if len(only) > 0 {
		allowed = slices.Clone(only)
	}

	return context.WithValue(ctx, protectionFlows{}, append(slices.Clone(flows), allowed))
}

// ProtectedAttributeError is a change to protected attributes outside a
// Keyring flow, as the PHP package's ProtectedAttributeException, naming
// those that may not change there.
type ProtectedAttributeError struct {
	Attributes []string
}

func (e *ProtectedAttributeError) Error() string {
	return fmt.Sprintf("keyring: attempted to change protected attribute(s) [%s] outside a Keyring flow. Use Keyring's email and password change flows, or Keyring.WithoutProtection for trusted admin tooling", strings.Join(e.Attributes, ", "))
}

// ReservedAddressError is a user saved with an address held for someone
// else while their email change can still be undone, as the PHP package's
// ReservedAddressException.
type ReservedAddressError struct {
	Attribute string
}

func (e *ReservedAddressError) Error() string {
	return fmt.Sprintf("keyring: the %s is reserved for the account that had it, while its email change can still be undone", e.Attribute)
}

// ProtectedAttributes are the user's attributes only Keyring's flows may
// change, as the PHP package's ProtectedAttributes::all(): "password" once
// Keyring changes passwords, Config.Email once it changes addresses, and
// those in Config.Protected, each once.
func (k *Keyring[U]) ProtectedAttributes() []string {
	return protectedAttributes(k.config)
}

func protectedAttributes(cfg Config) []string {
	var all []string
	if cfg.Features.UpdatePasswords {
		all = append(all, passwordAttribute)
	}
	if cfg.Features.EmailChanges {
		all = append(all, cfg.Email)
	}
	for _, attribute := range append(all, cfg.Protected...) {
		if !slices.Contains(all, attribute) {
			all = append(all, attribute)
		}
	}

	return all
}

// checkProtection refuses, at Register, protected attributes nothing
// guards: a user type without an Updating hook, when the application
// hasn't said it calls [Keyring.GuardChanges] itself. The PHP package's
// HasKeyring trait guards every save on its own; the hook is the nearest
// Laravel for Go has.
func checkProtection[U any](cfg Config) error {
	protected := protectedAttributes(cfg)
	if len(protected) == 0 || cfg.GuardChangesManually {
		return nil
	}
	if _, hooked := any(new(U)).(model.UpdatingHook); hooked {
		return nil
	}

	return fmt.Errorf("keyring: [%s] may only change through Keyring's flows, but *%s has no Updating hook to refuse other changes: add one that returns keyring.From[%[2]s](ctx).GuardChanges(ctx, u, values), or, for users that aren't Laravel for Go models, set Config.GuardChangesManually and call GuardChanges before every write of a user", strings.Join(protected, ", "), reflect.TypeFor[U]())
}

// GuardChanges refuses a change to user that writes values, unless it's
// allowed: a protected attribute outside a Keyring flow that may change it
// is a [*ProtectedAttributeError], and an address held for someone else a
// [*ReservedAddressError], even in a flow or WithoutProtection, as the PHP
// package's HasKeyring checks each save of the user model. Call it from the
// user model's Updating hook, or before a write that doesn't go through it,
// with the columns it writes.
//
// A column counts as changed when it differs from user's stored row, read
// with ctx (inside the hook's transaction), as Eloquent's isDirty() asks:
// model.Save hands the hook every column with the new values already on
// user, and model.Update the changed ones with the old values still there,
// so neither the values alone nor user can tell. Without a user, or a
// stored row, every protected column the values write counts as changed.
//
// A change of address that's let through also forgets the reset link the
// old address was sent, as the PHP package does on any save that changes
// the address: a link sent before the address changed must not work again
// if it comes back, or for whoever gets it next. In the hook that rolls
// back with the save; called before a write of its own, the link is gone
// even if the write then fails.
//
// Creating a user isn't a change: check its address with
// [Keyring.AddressReserved].
func (k *Keyring[U]) GuardChanges(ctx context.Context, user *U, values db.Values) error {
	flows, _ := ctx.Value(protectionFlows{}).([][]string)

	var refused []string
	for _, attribute := range k.ProtectedAttributes() {
		value, writes := values[attribute]
		if !writes {
			continue
		}
		if len(flows) > 0 {
			if allowed := flows[len(flows)-1]; allowed == nil || slices.Contains(allowed, attribute) {
				continue
			}
		}
		changed, err := storedDiffers(ctx, user, attribute, value)
		if err != nil {
			return err
		}
		if changed {
			refused = append(refused, attribute)
		}
	}
	if len(refused) > 0 {
		return &ProtectedAttributeError{Attributes: refused}
	}

	address, ok := addressIn(values[k.config.Email])
	if !ok {
		return nil
	}
	changed, err := storedDiffers(ctx, user, k.config.Email, address)
	if err != nil || !changed {
		return err
	}
	reserved, err := k.AddressReserved(ctx, address, user)
	if err != nil {
		return err
	}
	if reserved {
		return &ReservedAddressError{Attribute: k.config.Email}
	}
	if user == nil {
		return nil
	}
	before, err := storedAddress(ctx, user, k.config.Email)
	if err != nil || before == "" {
		return err
	}

	return k.forgetResetLinksOf(ctx, before)
}

// addressIn is the address a write sets: text, or a *string that isn't
// nil.
func addressIn(value any) (string, bool) {
	switch address := value.(type) {
	case string:
		return address, true
	case *string:
		if address != nil {
			return *address, true
		}
	}

	return "", false
}

// storedColumn is the query for column of user's stored row, or false when
// the user type has no such column.
func storedColumn[U any](user *U, column string) (query *db.Query, ok bool) {
	defer func() {
		if recover() != nil {
			query, ok = nil, false
		}
	}()

	return model.Query[U]().Where("id", "=", idOf(user)).Select(column), true
}

// storedDiffers reports whether writing value to column changes user's
// stored row, read with ctx. A column it can't compare (no user, no such
// column or row, an SQL expression) counts as changed.
func storedDiffers[U any](ctx context.Context, user *U, column string, value any) (bool, error) {
	if user == nil {
		return true, nil
	}
	if _, raw := value.(db.Expr); raw {
		return true, nil
	}
	query, ok := storedColumn(user, column)
	if !ok {
		return true, nil
	}

	written := reflect.ValueOf(value)
	for written.IsValid() && written.Kind() == reflect.Pointer {
		if written.IsNil() {
			written = reflect.Value{}

			break
		}
		written = written.Elem()
	}
	if !written.IsValid() {
		null, err := query.WhereNull(column).Exists(ctx)

		return !null, err
	}

	held := reflect.New(reflect.PointerTo(written.Type()))
	if err := query.FirstInto(ctx, held.Interface()); err != nil {
		if _, gone := errors.AsType[*db.NotFoundError](err); gone {
			return true, nil
		}

		return false, err
	}
	if held.Elem().IsNil() {
		return true, nil
	}

	return !sameValue(held.Elem().Elem(), written), nil
}

// sameValue reports whether two values of one type are the same, by their
// Equal method when they have one (a time.Time in another zone is the
// same time).
func sameValue(a, b reflect.Value) bool {
	if equal := a.MethodByName("Equal"); equal.IsValid() && equal.Type().NumIn() == 1 && equal.Type().In(0) == b.Type() &&
		equal.Type().NumOut() == 1 && equal.Type().Out(0).Kind() == reflect.Bool {
		return equal.Call([]reflect.Value{b})[0].Bool()
	}

	return reflect.DeepEqual(a.Interface(), b.Interface())
}

// storedAddress is user's address as their stored row has it, or "".
func storedAddress[U any](ctx context.Context, user *U, column string) (string, error) {
	query, ok := storedColumn(user, column)
	if !ok {
		return "", nil
	}
	var address *string
	if err := query.FirstInto(ctx, &address); err != nil {
		if _, gone := errors.AsType[*db.NotFoundError](err); gone {
			return "", nil
		}

		return "", err
	}
	if address == nil {
		return "", nil
	}

	return *address, nil
}

// signedInAs is whoever ctx is signed in as, found through any context
// that wraps the request (or carries auth.WithUser), or nil: outside a
// request, signed out, or signed in as another user type.
func signedInAs[U any](ctx context.Context) (user *U) {
	defer func() {
		if recover() != nil {
			user = nil
		}
	}()
	if auth.ID(ctx) == "" {
		return nil
	}

	return auth.User[U](ctx)
}

// WithoutProtection runs change as a flow that may change any protected
// attribute, for trusted admin tooling, as the PHP package's
// Keyring::withoutProtection(): change gets a context that
// [Keyring.GuardChanges] lets through, but for an address held for
// someone else, which no flow may take. Every use dispatches
// [ProtectionBypassed], with the reason, which the security log writes as
// protection_bypassed, about whoever is signed in on ctx (a request, or a
// context made from one), before change runs: a bypass that can't be
// logged doesn't happen, and its error is returned.
func (k *Keyring[U]) WithoutProtection(ctx context.Context, reason string, change func(ctx context.Context) error) error {
	bypassed := ProtectionBypassed[U]{Reason: reason, Actor: signedInAs[U](ctx)}
	if err := event.Dispatch(ctx, bypassed); err != nil {
		return err
	}

	return change(changingProtected(ctx))
}
