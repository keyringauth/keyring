package keyring

import (
	"fmt"
	"slices"
	"testing"

	"go.laravel.com/middleware"
	"go.laravel.com/web"
)

// endUnsavedSignIns runs ahead of noteSessionStart, so it sees the answer
// once the overlap has taken the cookies off a session it didn't save: a
// sign in on that session is left with nobody on it, and is ended. Inside
// it, it would see the session's cookie still on and take it as saved.
func TestEndingUnsavedSignInsSeesTheCookiesTheOverlapTakesOff(t *testing.T) {
	t.Parallel()

	for _, overlapping := range []bool{true, false} {
		stack := web.Stack{middleware.EncryptCookies{}, middleware.StartSession{}}
		placeSessionLock(&stack, overlapping, "remembered_session")
		placeEndUnsavedSignIns(&stack)

		at := func(is func(m web.Middleware) bool) int { return slices.IndexFunc(stack, is) }
		ending := at(func(m web.Middleware) bool { _, ok := m.(endUnsavedSignIns); return ok })
		noting := at(func(m web.Middleware) bool { _, ok := m.(noteSessionStart); return ok })
		locking := at(func(m web.Middleware) bool { _, ok := m.(sessionLock); return ok })
		starting := at(startsSession)
		var names []string
		for _, m := range stack {
			names = append(names, fmt.Sprintf("%T", m))
		}

		if overlapping && !(ending >= 0 && ending < noting && noting < locking && locking < starting) {
			t.Errorf("with overlapping requests the web group is %v, want endUnsavedSignIns ahead of noteSessionStart, the lock and StartSession", names)
		}
		if !overlapping && !(noting < 0 && ending >= 0 && ending < locking && locking < starting) {
			t.Errorf("without overlapping requests the web group is %v, want endUnsavedSignIns ahead of the lock and StartSession", names)
		}
	}
}
