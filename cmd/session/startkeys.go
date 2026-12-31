package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/truvity/session/core"
	"github.com/truvity/session/internal/sealer"
)

// The data keys of a sign-in, opened at the start of `session serve` (decision 0079). The signing pairs are opened by the start
// before this (startSite, decision 0070); the data keys were opened by the first request that needed one, so a server that was
// restarted and then lost its key store could not take a sign-in.

// dataKeysLimit bounds the opening of the data keys at the start, all sites together: the server listens at most this much later. A
// test shortens it.
var dataKeysLimit = 5 * time.Second

// dataKeyNotOpened is the warning of a site whose data keys the start could not open.
const dataKeyNotOpened = "a data key of a sign-in is not opened at the start; a request that needs it tries again"

// openDataKeysAtStart opens the data keys that a sign-in uses of every site that people sign in at. It is best effort, as
// openPairsAtStart is. It runs after requireGenerations, so only a server that is going to serve makes a key that is not there yet.
func (a *app) openDataKeysAtStart(ctx context.Context) {
	a.openAtStart(ctx, dataKeysLimit, func(ctx context.Context, s *siteApp) error { return s.openDataKeys(ctx) },
		func(ctx context.Context, site string, err error) {
			slog.WarnContext(ctx, dataKeyNotOpened, "site", site, "error", err.Error())
		})
}

// openDataKeys opens the data keys of a sign-in by using each once and discarding what it gives: the keys of the sign-in record and
// of the session record, the two keyed hashes of store keys, and this month's pseudonym key of the audit records. The key of the
// exchanged tokens is not one of them: a sign-in does not exchange.
//
// The five are asked for side by side, so that each is started within the limit also when the key store is slow: the seal block goes
// on with an open that its caller has left, and keeps what comes. A store that is away is so asked for five keys for each site. The
// error is all the failures, each with its purpose.
func (s *siteApp) openDataKeys(ctx context.Context) error {
	if s.sealer == nil || !s.file.HasLoginIssuer() {
		return nil
	}
	// The input is no store key and no person: nothing that is made here is kept or compared.
	in := []byte("session start")
	seal := func(p string) error { _, err := s.sealer.Seal(ctx, p, in, in); return err }
	mac := func(p string) error { _, err := s.sealer.Mac(ctx, p, in); return err }
	// The epoch is the UTC month as YYYYMM, as the audit emitter names it.
	pseudonym := func(string) error {
		now := time.Now().UTC()
		_, err := s.sealer.Pseudonym(ctx, "session start", in, uint32(now.Year()*100+int(now.Month()))) //nolint:gosec // G115: a year and a month
		return err
	}
	keys := []struct {
		purpose string
		open    func(string) error
	}{
		{core.PurposeSignInRecord, seal},
		{core.PurposeSessionRecord, seal},
		{core.PurposeSessionKey, mac},
		{core.PurposeLookupKey, mac},
		{sealer.PseudonymPurpose, pseudonym},
	}
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Go(func() {
			if err := k.open(k.purpose); err != nil {
				errs[i] = fmt.Errorf("%s: %w", k.purpose, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}
