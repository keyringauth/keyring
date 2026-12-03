package keyring

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Protected attributes, as the PHP package's ProtectedAttributes: the
// user's attributes that may only change through Keyring's flows. The
// password once Keyring changes passwords (Features.UpdatePasswords), the
// address once it changes addresses (Features.EmailChanges), and any the
// application lists in [Config.Protected].
//
// The PHP package checks every save of the user model, on Eloquent's
// updating event. Laravel Go's models have an Updating hook instead, which
// the application's user model implements by calling [Keyring.GuardChanges]
// with the columns the save writes:
//
//	func (u *User) Updating(ctx context.Context, values db.Values) error {
//		return keyring.From[User](ctx).GuardChanges(ctx, u, values)
//	}
//
// That refuses, outside Keyring's flows, any protected attribute among
// them, and an address held for someone else (see [Keyring.AddressReserved]).
// A save that doesn't go through the model (db.Table) calls it the same
// way. Keyring's flows run the application's actions (a new password)
// inside a flow that lets them through: the context they're given carries
// it. For trusted admin tooling, such as a support agent fixing an address,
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
	var all []string
	if k.config.Features.UpdatePasswords {
		all = append(all, passwordAttribute)
	}
	if k.config.Features.EmailChanges {
		all = append(all, k.config.Email)
	}
	for _, attribute := range append(all, k.config.Protected...) {
		if !slices.Contains(all, attribute) {
			all = append(all, attribute)
		}
	}

	return all
}

// GuardChanges refuses a change to user that writes values, unless it's
// allowed: a protected attribute outside a Keyring flow that may change it
// is a [*ProtectedAttributeError], and an address held for someone else a
// [*ReservedAddressError], as the PHP package's HasKeyring checks each
// save of the user model. Call it from the user model's Updating hook, or
// before a write that doesn't go through it, with the columns it writes.
// Creating a user isn't a change: check its address with
// [Keyring.AddressReserved].
func (k *Keyring[U]) GuardChanges(ctx context.Context, user *U, values db.Values) error {
	if refused := guardProtected(ctx, k.ProtectedAttributes(), values); len(refused) > 0 {
		return &ProtectedAttributeError{Attributes: refused}
	}

	address, ok := values[k.config.Email].(string)
	if !ok || user == nil || address == emailOf(user) {
		return nil
	}
	reserved, err := k.AddressReserved(ctx, address, user)
	if err != nil {
		return err
	}
	if reserved {
		return &ReservedAddressError{Attribute: k.config.Email}
	}

	return nil
}

// guardProtected is which of the protected attributes values writes that
// the innermost flow running in ctx may not change: all of them outside a
// flow, none in one that may change them all.
func guardProtected(ctx context.Context, protected []string, values db.Values) []string {
	flows, _ := ctx.Value(protectionFlows{}).([][]string)

	var refused []string
	for _, attribute := range protected {
		if _, changed := values[attribute]; !changed {
			continue
		}
		if len(flows) > 0 {
			allowed := flows[len(flows)-1]
			if allowed == nil || slices.Contains(allowed, attribute) {
				continue
			}
		}
		refused = append(refused, attribute)
	}

	return refused
}

// WithoutProtection runs change as a flow that may change any protected
// attribute, for trusted admin tooling, as the PHP package's
// Keyring::withoutProtection(): change gets a context that
// [Keyring.GuardChanges] lets through. Every use dispatches
// [ProtectionBypassed], with the reason, which the security log writes as
// protection_bypassed, about whoever is signed in on ctx's request, before
// change runs: a bypass that can't be logged doesn't happen, and its error
// is returned.
func (k *Keyring[U]) WithoutProtection(ctx context.Context, reason string, change func(ctx context.Context) error) error {
	bypassed := ProtectionBypassed[U]{Reason: reason}
	if r, ok := ctx.(*web.Request); ok && hasGuard(r) {
		bypassed.Actor = auth.User[U](r)
	}
	if err := event.Dispatch(ctx, bypassed); err != nil {
		return err
	}

	return change(changingProtected(ctx))
}
