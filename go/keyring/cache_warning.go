package keyring

import (
	"context"
	"log/slog"
	"sync"

	"go.laravel.com/cache"
	"go.laravel.com/config"
)

// checkedCaches are the applications whose cache store Keyring has looked
// at, by their settings, so each is looked at once in a process.
var checkedCaches sync.Map

// perProcessCacheMessage is the warning for a cache store only this
// process sees.
const perProcessCacheMessage = "Keyring keeps its rate limits, its locks (the session lock and the account's among them) and replaced session IDs in the application's cache store, which is the memory store or the discard store, so each process keeps its own, or none is kept: the limits count, and the locks hold, only within one process, and a request another process serves can undo a sign in it overlaps. Set CACHE_STORE to a store every process and server shares, such as database or redis."

// cacheIsProcessLocal reports whether the application's cache store is one
// no other process shares, as the Rust crate's cache_is_process_local():
// Laravel for Go's memory store, which only this process sees, or its discard
// store, which keeps nothing, so its locks hold nothing back.
func cacheIsProcessLocal(ctx context.Context) bool {
	switch cache.Use(config.From(ctx).Cache.Store).Resolve(ctx).Store().(type) {
	case *cache.MemoryStore, cache.DiscardStore, *cache.DiscardStore:
		return true
	}

	return false
}

// warnOfPerProcessCache warns once, the first time a process serves a
// request, when the application's cache store is one only that process
// sees (cacheIsProcessLocal), as the PHP package warns of an array store.
// Not in tests, which run in one process, as the PHP package doesn't under
// unit tests.
func warnOfPerProcessCache(ctx context.Context) {
	cfg := config.From(ctx)
	if _, checked := checkedCaches.LoadOrStore(cfg, true); checked || cfg.App.Env == config.Testing {
		return
	}

	if cacheIsProcessLocal(ctx) {
		slog.Default().WarnContext(ctx, perProcessCacheMessage, slog.Group(logGroup, slog.String("cache_store", cfg.Cache.Store)))
	}
}
