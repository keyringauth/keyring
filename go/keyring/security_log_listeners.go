package keyring

import (
	"context"
	"time"

	laravel "go.laravel.com"
)

// securityLogListeners turn Keyring's events into security log entries, as
// the PHP package's RecordSecurityEvents does. They run as each event is
// dispatched, as PHP's do, in the dispatch's context, so an entry has the
// request's address, browser and ID. None fails the dispatch: a failed
// write is reported, as Record says. They're a package's listeners, so
// they run before the application's, and one of those that fails can't
// keep an entry from being written (see Register).
//
// An impersonation's start is logged by Keyring itself, before the browser
// changes hands, so it never starts unlogged; its end by a listener here.
func (k *Keyring[U]) securityLogListeners() []laravel.Listener {
	return []laravel.Listener{
		laravel.ListenAtDispatch(k.loggedSignIn),
		laravel.ListenAtDispatch(k.loggedFailure),
		laravel.ListenAtDispatch(k.loggedRecoveryCode),
		laravel.ListenAtDispatch(k.loggedClone),
		laravel.ListenAtDispatch(k.loggedLockout),
		laravel.ListenAtDispatch(k.loggedRateLimit),
		laravel.ListenAtDispatch(k.loggedAccountLock),
		laravel.ListenAtDispatch(k.loggedSignOut),
		laravel.ListenAtDispatch(k.loggedNewDevice),
		laravel.ListenAtDispatch(k.loggedSessionEnd),
		laravel.ListenAtDispatch(k.loggedConfirm),
		laravel.ListenAtDispatch(k.loggedContest),
		laravel.ListenAtDispatch(k.loggedResume),
		laravel.ListenAtDispatch(k.loggedReuse),
		laravel.ListenAtDispatch(k.loggedUnrecordedDevice),
		laravel.ListenAtDispatch(k.loggedRevocation),
		laravel.ListenAtDispatch(k.loggedAccessRefusal),
		laravel.ListenAtDispatch(k.loggedDeviceRevoke),
		laravel.ListenAtDispatch(k.loggedLinkRefusal),
		laravel.ListenAtDispatch(k.loggedPasswordChange),
		laravel.ListenAtDispatch(k.loggedPasswordReset),
		laravel.ListenAtDispatch(k.loggedPasswordRemoval),
		laravel.ListenAtDispatch(k.loggedPasswordRemovalRefusal),
		laravel.ListenAtDispatch(k.loggedPasswordOutcome),
		laravel.ListenAtDispatch(k.loggedAuthenticatorRemoval),
		laravel.ListenAtDispatch(k.loggedAuthenticatorAddition),
		laravel.ListenAtDispatch(k.loggedRecoveryCodes),
		laravel.ListenAtDispatch(k.loggedEnrollmentRefusal),
		laravel.ListenAtDispatch(k.loggedRemovalRefusal),
		laravel.ListenAtDispatch(k.loggedVerificationRefusal),
		laravel.ListenAtDispatch(k.loggedRisk),
		laravel.ListenAtDispatch(k.loggedEmailChangeRequest),
		laravel.ListenAtDispatch(k.loggedEmailChange),
		laravel.ListenAtDispatch(k.loggedEmailChangeRevert),
		laravel.ListenAtDispatch(k.loggedProtectionBypass),
		laravel.ListenAtDispatch(k.loggedImpersonationEnd),
	}
}

// loggedEmailChangeRequest logs a change of address asked for, as
// email_change_requested.
func (k *Keyring[U]) loggedEmailChangeRequest(ctx context.Context, e EmailChangeRequested[U]) error {
	k.Record(ctx, Entry[U]{Type: "email_change_requested", User: e.User})

	return nil
}

// loggedEmailChange logs a change of address that applied, as
// email_changed.
func (k *Keyring[U]) loggedEmailChange(ctx context.Context, e EmailChanged[U]) error {
	k.Record(ctx, Entry[U]{Type: "email_changed", User: e.User})

	return nil
}

// loggedEmailChangeRevert logs a change of address undone from the old
// address, as email_change_reverted, a warning.
func (k *Keyring[U]) loggedEmailChangeRevert(ctx context.Context, e EmailChangeReverted[U]) error {
	k.Record(ctx, Entry[U]{Type: "email_change_reverted", User: e.User})

	return nil
}

// loggedProtectionBypass logs protected attributes let through outside
// Keyring's flows, as protection_bypassed, about whoever made the change,
// with the reason given. It's the one entry whose failure fails its
// dispatch, as the PHP package's recordOrFail(): a bypass that can't be
// logged doesn't happen.
func (k *Keyring[U]) loggedProtectionBypass(ctx context.Context, e ProtectionBypassed[U]) error {
	var reason any
	if e.Reason != "" {
		reason = e.Reason
	}
	_, err := k.RecordOrFail(ctx, Entry[U]{Type: "protection_bypassed", User: e.Actor, Meta: Meta{{"reason", reason}}})

	return err
}

// loggedRisk logs what the risk signals found, and what was done about
// it, as risk_ and the action's name (risk_step_up, risk_denied, ...),
// with the checkpoint, the score and each finding's reason in meta.
func (k *Keyring[U]) loggedRisk(ctx context.Context, e RiskAssessed[U]) error {
	score := 0
	if e.Risk != nil {
		score = e.Risk.Score
	}
	k.Record(ctx, Entry[U]{Type: "risk_" + e.Action.Name(), User: e.User, Meta: Meta{
		{"checkpoint", string(e.Checkpoint)}, {"score", score}, {"reasons", e.Risk.Reasons()},
	}})

	return nil
}

// loggedAuthenticatorAddition logs a new sign-in method as
// authenticator_added, under its factor, with its name in meta.name.
func (k *Keyring[U]) loggedAuthenticatorAddition(ctx context.Context, e AuthenticatorAdded[U]) error {
	k.Record(ctx, Entry[U]{Type: "authenticator_added", User: e.User, Factor: e.Factor, Meta: Meta{{"name", e.Name}}})

	return nil
}

// loggedRecoveryCodes logs a new set of recovery codes as
// recovery_codes_generated, under the recovery factor.
func (k *Keyring[U]) loggedRecoveryCodes(ctx context.Context, e RecoveryCodesGenerated[U]) error {
	k.Record(ctx, Entry[U]{Type: "recovery_codes_generated", User: e.User, Factor: "recovery"})

	return nil
}

// loggedEnrollmentRefusal logs a sign-in method that wasn't added as
// enrollment_refused, under its factor, with why in meta.reason, capped
// as a refusal.
func (k *Keyring[U]) loggedEnrollmentRefusal(ctx context.Context, e EnrollmentRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "enrollment_refused", User: e.User, Factor: e.Factor, Meta: Meta{{"reason", e.Reason}}}, "", 0)

	return nil
}

// loggedVerificationRefusal logs a verification the pipeline's final gate
// refused as verification_refused, under the factor, with the steps whose
// checks weren't made in meta.skipped, capped as a refusal.
func (k *Keyring[U]) loggedVerificationRefusal(ctx context.Context, e VerificationRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "verification_refused", User: e.User, Factor: e.Factor, Meta: Meta{{"skipped", e.Skipped}}}, "", 0)

	return nil
}

// loggedRemovalRefusal logs a sign-in method that was kept as
// authenticator_removal_refused, under its factor, with its name and why
// in meta, capped as a refusal.
func (k *Keyring[U]) loggedRemovalRefusal(ctx context.Context, e AuthenticatorRemovalRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "authenticator_removal_refused", User: e.User, Factor: e.Factor, Meta: Meta{{"name", e.Name}, {"reason", e.Reason}}}, "", 0)

	return nil
}

// loggedPasswordChange logs a new password the user chose as
// password_changed.
func (k *Keyring[U]) loggedPasswordChange(ctx context.Context, e PasswordChanged[U]) error {
	k.Record(ctx, Entry[U]{Type: "password_changed", User: e.User})

	return nil
}

// loggedPasswordRemoval logs a password removed as password_removed.
func (k *Keyring[U]) loggedPasswordRemoval(ctx context.Context, e PasswordRemoved[U]) error {
	k.Record(ctx, Entry[U]{Type: "password_removed", User: e.User})

	return nil
}

// loggedPasswordRemovalRefusal logs a password that was kept as
// password_removal_refused, under the password factor, with why in
// meta.reason, capped as a refusal.
func (k *Keyring[U]) loggedPasswordRemovalRefusal(ctx context.Context, e PasswordRemovalRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "password_removal_refused", User: e.User, Factor: "password", Meta: Meta{{"reason", e.Reason}}}, "", 0)

	return nil
}

// loggedPasswordReset logs a reset as password_reset, saying in
// meta.sign_in_locks_cleared that the account's sign-in limits started
// over with it.
func (k *Keyring[U]) loggedPasswordReset(ctx context.Context, e PasswordReset[U]) error {
	k.Record(ctx, Entry[U]{Type: "password_reset", User: e.User, Meta: Meta{{"sign_in_locks_cleared", true}}})

	return nil
}

// loggedPasswordOutcome logs a reset or change whose action was stopped
// early as password_outcome_unknown, saying which in meta.via.
func (k *Keyring[U]) loggedPasswordOutcome(ctx context.Context, e PasswordOutcomeUnknown[U]) error {
	k.Record(ctx, Entry[U]{Type: "password_outcome_unknown", User: e.User, Meta: Meta{{"via", e.Via}}})

	return nil
}

// loggedAuthenticatorRemoval logs a sign-in method taken off the account
// as authenticator_removed, under its factor, with its name in meta.name.
func (k *Keyring[U]) loggedAuthenticatorRemoval(ctx context.Context, e AuthenticatorRemoved[U]) error {
	k.Record(ctx, Entry[U]{Type: "authenticator_removed", User: e.User, Factor: e.Factor, Meta: Meta{{"name", e.Name}}})

	return nil
}

// loggedConfirm logs a confirm as confirmed, with the factors it counted
// in meta.factors.
func (k *Keyring[U]) loggedConfirm(ctx context.Context, e Confirmed[U]) error {
	k.Record(ctx, Entry[U]{Type: "confirmed", User: e.User, Meta: Meta{{"factors", factorsOf(e.Factors)}}})

	return nil
}

// loggedContest logs a session two requests both carried on, which was
// ended for both, as session_contested, on the ended record's device, with
// its browser's name in meta.device (null for one Keyring can't name).
func (k *Keyring[U]) loggedContest(ctx context.Context, e SessionContested[U]) error {
	entry := Entry[U]{Type: "session_contested", User: e.User}
	if e.DeviceID != nil {
		entry.DeviceID = *e.DeviceID
	}
	entry.Meta = Meta{{"device", k.nameOf(ctx, e.UserAgent)}}
	k.Record(ctx, entry)

	return nil
}

// loggedResume logs a session "remember me" brought back as
// session_resumed, on the device it's on now. It proved nothing, so it's
// its own type and not a sign in.
func (k *Keyring[U]) loggedResume(ctx context.Context, e SessionResumed[U]) error {
	entry := Entry[U]{Type: "session_resumed", User: e.User}
	if e.DeviceID != nil {
		entry.DeviceID = *e.DeviceID
	}
	k.Record(ctx, entry)

	return nil
}

// loggedReuse logs "remember me" cookies used twice as remember_me_reused,
// on the ended record's device, with its browser's name in meta.device
// (null for one Keyring can't name). The entry's own address and browser
// are the request that brought the used cookies.
func (k *Keyring[U]) loggedReuse(ctx context.Context, e RememberMeReused[U]) error {
	entry := Entry[U]{Type: "remember_me_reused", User: e.User}
	if e.DeviceID != nil {
		entry.DeviceID = *e.DeviceID
	}
	entry.Meta = Meta{{"device", k.nameOf(ctx, e.UserAgent)}}
	k.Record(ctx, entry)

	return nil
}

// loggedUnrecordedDevice logs a session "remember me" brought back on a
// browser the account hadn't used, and had no room to record, as
// new_device on no device, with the browser's name in meta.device (null
// for one Keyring can't name).
func (k *Keyring[U]) loggedUnrecordedDevice(ctx context.Context, e UnrecordedDeviceSignedIn[U]) error {
	var named any
	if e.DeviceName != "" {
		named = e.DeviceName
	}
	k.Record(ctx, Entry[U]{Type: "new_device", User: e.User, Meta: Meta{{"device", named}}})

	return nil
}

// nameOf is a stored user agent's name for people, or nil for none or one
// Keyring can't name, for an entry's meta.
func (k *Keyring[U]) nameOf(ctx context.Context, agent *string) any {
	if agent == nil {
		return nil
	}
	if name := k.describeDevice(ctx, *agent); name != "" {
		return name
	}

	return nil
}

// loggedSignIn logs a sign in as signed_in, on the device it was made
// from, with the factors it proved in meta.factors.
func (k *Keyring[U]) loggedSignIn(ctx context.Context, e Authenticated[U]) error {
	k.Record(ctx, Entry[U]{Type: "signed_in", User: e.User, DeviceID: e.DeviceID, Meta: Meta{{"factors", factorsOf(e.Factors)}}})

	return nil
}

// factorsOf is the factors a sign in proved, as a list even when it's
// empty, as PHP's array_column() gives them.
func factorsOf(factors []string) []string {
	if factors == nil {
		return []string{}
	}

	return factors
}

// loggedFailure logs a wrong proof. On an account, it's factor_failed
// there. A name nobody has can be made up without end, so its failures are
// a refusal like any other, and only so many are kept per IP address.
//
// A failed second factor after a right password is the classic sign of a
// stolen password, so a failure at the challenge after the first step
// passed is logged as second_factor_failed too, an alert for the user, as
// the PHP package does when the event's attempt is past its first factor.
// A passkey alone that fails is a refusal on its account, counted against
// SecurityLog.Refusals there, as the Rust crate's audit found: only the
// address's limit bounds how often one is tried, so anyone with a
// credential's ID could otherwise write that account a row a request. The
// PHP package writes every one.
func (k *Keyring[U]) loggedFailure(ctx context.Context, e FactorFailed[U]) error {
	if e.User == nil {
		k.RecordRefusal(ctx, Entry[U]{Type: "factor_failed", Factor: e.Factor}, "", 0)

		return nil
	}
	if e.Identifying && e.Factor == "passkey" {
		k.RecordRefusal(ctx, Entry[U]{Type: "factor_failed", User: e.User, Factor: e.Factor}, "", 0)

		return nil
	}

	k.Record(ctx, Entry[U]{Type: "factor_failed", User: e.User, Factor: e.Factor})
	if e.AfterFirstFactor() {
		k.Record(ctx, Entry[U]{Type: "second_factor_failed", User: e.User, Factor: e.Factor})
	}

	return nil
}

// loggedRecoveryCode logs a recovery code used as recovery_code_used, with
// how many the set has left in meta.remaining.
func (k *Keyring[U]) loggedRecoveryCode(ctx context.Context, e RecoveryCodeUsed[U]) error {
	k.Record(ctx, Entry[U]{Type: "recovery_code_used", User: e.User, Factor: "recovery", Meta: Meta{{"remaining", e.Remaining}}})

	return nil
}

// loggedClone logs a passkey whose count didn't go up as clone_suspected,
// a critical entry, with the passkey's name in meta.name.
func (k *Keyring[U]) loggedClone(ctx context.Context, e CloneSuspected[U]) error {
	k.Record(ctx, Entry[U]{Type: "clone_suspected", User: e.User, Factor: e.Factor, Meta: Meta{{"name", e.Name}}})

	return nil
}

// loggedLockout logs a rate limit's refusal as locked_out. The event comes
// for every request a lock refuses, which a client can send as fast as it
// likes, so the log says once that the lock is there: one entry per factor
// and IP address, until the wait the lock gave is over. A refusal waiting
// won't end, at the cap on failures in a row, is noted once for as long as
// the longest lock.
func (k *Keyring[U]) loggedLockout(ctx context.Context, e Lockout) error {
	wait := k.config.Limits.LongestLock
	var retryAfter any
	if e.RetryAfter != nil {
		wait, retryAfter = time.Duration(*e.RetryAfter)*time.Second, *e.RetryAfter
	}

	k.RecordRefusal(ctx, Entry[U]{Type: "locked_out", Factor: e.Factor, Meta: Meta{{"retry_after", retryAfter}}}, e.Factor, wait)

	return nil
}

// loggedRateLimit logs a request a rate limit on Keyring's routes refused
// as a refusal of rate_limited, with the limiter, the route's name and the
// seconds until it lets one through in meta. A limit refuses every request
// until it's waited out, and is logged once for that wait: per limiter and
// route, for the account that's signed in or the IP address that asked.
func (k *Keyring[U]) loggedRateLimit(ctx context.Context, e RateLimited[U]) error {
	var route any
	if e.Route != "" {
		route = e.Route
	}
	entry := Entry[U]{Type: "rate_limited", User: e.User, Meta: Meta{{"limiter", e.Limiter}, {"route", route}, {"retry_after", e.RetryAfter}}}
	k.RecordRefusal(ctx, entry, e.Limiter+"|"+e.Route, time.Duration(e.RetryAfter)*time.Second)

	return nil
}

// loggedAccountLock logs a failure that got a factor refused for the
// account until its limits are cleared, as account_locked.
func (k *Keyring[U]) loggedAccountLock(ctx context.Context, e AccountLocked[U]) error {
	k.Record(ctx, Entry[U]{Type: "account_locked", User: e.User, Factor: e.Factor})

	return nil
}

// loggedSignOut logs a sign out as signed_out.
func (k *Keyring[U]) loggedSignOut(ctx context.Context, e LoggedOut[U]) error {
	k.Record(ctx, Entry[U]{Type: "signed_out", User: e.User})

	return nil
}

// loggedNewDevice logs a sign in from a browser the account hadn't used as
// new_device, on that device, with what it was in meta.device.
func (k *Keyring[U]) loggedNewDevice(ctx context.Context, e NewDeviceSignedIn[U]) error {
	device := Device{ID: e.DeviceID, Location: e.DeviceLocation}
	if e.DeviceName != "" {
		device.Name = &e.DeviceName
	}
	k.Record(ctx, Entry[U]{Type: "new_device", User: e.User, DeviceID: e.DeviceID, Meta: Meta{{"device", device.Description()}}})

	return nil
}

// loggedSessionEnd logs a session Keyring signed out on its own as
// session_ended, with why in meta.reason.
func (k *Keyring[U]) loggedSessionEnd(ctx context.Context, e SessionEnded[U]) error {
	k.Record(ctx, Entry[U]{Type: "session_ended", User: e.User, Meta: Meta{{"reason", e.Reason}}})

	return nil
}

// loggedRevocation logs sessions the user ended from the sessions list as
// sessions_revoked, with how many in meta.count.
func (k *Keyring[U]) loggedRevocation(ctx context.Context, e SessionsRevoked[U]) error {
	k.Record(ctx, Entry[U]{Type: "sessions_revoked", User: e.User, Meta: Meta{{"count", e.Count}}})

	return nil
}

// loggedAccessRefusal logs something of Keyring's a user asked for that
// isn't theirs as access_refused, a refusal, with what it was in
// meta.resource and what it was asked for by in meta.id, cut to 64
// columns as the PHP package's Str::limit() cuts it.
func (k *Keyring[U]) loggedAccessRefusal(ctx context.Context, e AccessRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "access_refused", User: e.User, Meta: Meta{{"resource", e.Resource}, {"id", limited(e.ID, 64)}}}, "", 0)

	return nil
}

// loggedDeviceRevoke logs a device signed out as device_revoked, or
// device_reported when the user said it wasn't them, on that device, with
// what it was in meta.device.
func (k *Keyring[U]) loggedDeviceRevoke(ctx context.Context, e DeviceRevoked[U]) error {
	kind := "device_revoked"
	if e.Reported {
		kind = "device_reported"
	}
	k.Record(ctx, Entry[U]{Type: kind, User: e.User, DeviceID: e.Device.ID, Meta: Meta{{"device", e.Device.Description()}}})

	return nil
}

// loggedLinkRefusal logs an emailed link turned away as link_refused, a
// refusal, with the link's name in meta.link and why in meta.reason.
func (k *Keyring[U]) loggedLinkRefusal(ctx context.Context, e LinkRefused[U]) error {
	k.RecordRefusal(ctx, Entry[U]{Type: "link_refused", User: e.User, Meta: Meta{{"link", e.Link}, {"reason", e.Reason}}}, "", 0)

	return nil
}
