package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/truvity/session/core"
)

// The data keys of a sign-in, opened at the start of `session serve` (decision 0080). The signing pairs are opened by the start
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
// exchanged tokens is not one of them: a sign-in does not exchange. The first failure ends it, so that a store that is away is
// asked once for a site.
func (s *siteApp) openDataKeys(ctx context.Context) error {
	if s.sealer == nil || !s.file.HasLoginIssuer() {
		return nil
	}
	// The input is no store key and no person: nothing that is made here is kept or compared.
	in := []byte("session start")
	for _, p := range []string{core.PurposeSignInRecord, core.PurposeSessionRecord} {
		if _, err := s.sealer.Seal(ctx, p, in, in); err != nil {
			return err
		}
	}
	for _, p := range []string{core.PurposeSessionKey, core.PurposeLookupKey} {
		if _, err := s.sealer.Mac(ctx, p, in); err != nil {
			return err
		}
	}
	// The epoch is the UTC month as YYYYMM, as the audit emitter names it.
	now := time.Now().UTC()
	_, err := s.sealer.Pseudonym(ctx, "session start", in, uint32(now.Year()*100+int(now.Month()))) //nolint:gosec // G115: a year and a month
	return err
}
