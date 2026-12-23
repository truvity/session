// Package sealedkeys is the sealed-key driver of records 0045 and 0046: the working keys are sealed to the card of every node, and
// the cards that count are named by a signed recipients list (package recipients). The Controller verifies each list that arrives,
// re-wraps the seal blocks when a newer one is accepted, persists the version only after the re-wrap, and says every change and every
// refusal twice: as an audit event and as an alert.
//
// The version store keeps the last good signed list (document, signature, signer) in the same record as the version and the digest, so
// a node starts from that cache when the list's source is unreachable (record 0046, decision 7). The cache is never a trust source: it
// is re-verified against the pinned operator keys at every start and used only if its version and digest equal the stored ones.
//
// The list arrives inside the existing signed site file or policy bundle, with no new delivery channel (decision 8, the owner's answer
// Q11 of 2026-12-09). The Controller takes a recipients.Signed; taking it out of the site file is the wiring into cmd/session, which
// is part 2 and is not in this package.
//
// This is a first draft. What it does not do is listed in the pull request that added it: the extraction of the list from the signed
// site file, the routing of the alert, the sharing of the card's rate with the other product, the copy of the core nodes' key set and
// the wiring into cmd/session. The audit catalogue row of the re-wrap event is also part 2's (the owner's answer Q12), under that
// change's deployment review.
package sealedkeys
