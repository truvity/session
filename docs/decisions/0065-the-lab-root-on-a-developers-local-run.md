# 0065. A developer's local run may use atoom's lab root

Status: proposed. Adds to [0064](0064-postgresql-and-a-memory-store-in-the-process.md) and [0052](0052-session-moves-to-wrapped-signing-rings-under-one-root-key-per-installation.md); supersedes nothing.

## Context

With [0064](0064-postgresql-and-a-memory-store-in-the-process.md), `session serve` runs on a developer's machine with its store in memory, but its root must be on AWS KMS, so the developer also needs a KMS emulator with the root key in it. atoom's software key driver, which session already links, has a lab root (atoom's record 0049, `Options.LabRoot`): the root layer of the key port over a key set in a file of the state directory, for development and lab hosts only. A root in a file protects nothing against whoever can read the file.

## Decision

1. **`--root-key lab`** is the lab root in the process, with its file in `--key-dir`. It takes no key, and it is a choice of `--root-key` only, never of `--key`.
2. **It is accepted only with `--memory-store-loses-everything`.** So every refusal of point 4 of 0064 applies to it: every other store, every other command, and each mark of a real installation. `session ring`, `session mint`, `session site erase` and `session authorizer` refuse it.
3. **What point 4 asked of the root** (a KMS emulator on the loopback) is met by the lab root instead. A `--kms-endpoint` that is given must still be on the loopback, and a key named on AWS KMS (`--key`, `--overlap-key`) needs one there, so that no local run on the lab root calls AWS KMS itself.
4. **`session serve` makes the lab root** when `--key-dir` has none, and leaves one that is there as it is. It takes a directory of its own: unless it is absent, empty, or holds this installation's lab root and only the keys of the run's purposes, the start is refused and nothing is written, so that a run pointed at a real installation's keys leaves them as they are. Two first starts at the same moment on one directory may each add a version to the root; each process has its own store in memory, so neither notices. The start logs a warning that the root is not for real use.
5. **One software driver holds the lab root and the software keys of the directory**, because the driver refuses a directory that holds a file of a purpose it was not declared. The local run's minter therefore declares the wrapping key and an anchor key beside the root; it makes and uses neither. This is inside the one process that 0064 point 5 already joins.

The emulator way of 0064 works as before.

## Consequences

- A local run needs no KMS, no AWS region and no credentials.
- A start that keeps a key in a directory that holds a lab root, without `--root-key lab`, is refused: the software driver finds a file of a purpose it was not declared. Such a directory is not one for a real installation.
- The process is hardened as before.
- The name of the root's file is atoom's and is not exported: session looks for it to decide whether to make the root. A test fails if a second start changes the file.

## Roads not taken

- **The lab root with another store**, for a local run whose sessions survive a restart: sessions and signing keys on a PostgreSQL or a DynamoDB look like an installation, and nothing marks a development one.
- **A switch of its own** beside `--root-key` to turn the lab root on: the store in memory already is that switch, and is refused where it matters.
- **A directory of its own for the lab root** inside `--key-dir`: the software driver refuses a directory with anything that is not a key file.
