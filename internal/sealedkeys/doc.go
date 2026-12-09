// Package sealedkeys is the sealed-key driver of records 0045 and 0046: the working keys are sealed to the card of every node, and
// the cards that count are named by a signed recipients list (package recipients). The Controller verifies each list that arrives,
// re-wraps the seal blocks when a newer one is accepted, persists the version only after the re-wrap, and says every change and every
// refusal twice: as an audit event and as an alert.
//
// This is a first draft. What it does not do is listed in the pull request that added it: the delivery of the list, the routing of
// the alert, the sharing of the card's rate with the other product, the copy of the core nodes' key set, the audit catalogue row and
// the wiring into cmd/session.
package sealedkeys
