# 0081. The emitter name is the record's actor

Status: proposed (the deployment's review is open)
Date: 2027-01-01

Supersedes one sentence of [0032](0032-atoom-0.8.0-transports-and-the-appconfig-source.md): the emitter name of the in-process drivers is not `session`.

## Context

A transport names the emitter of each message: the header `Atoom-Emitter` of NATS, the message attribute `atoom-emitter` of SQS. Every record of session says `actor.user.uid` = `session@<scope>`, where the scope is `--audit-scope` (`local` when unset).

The writer of [truvity/audit](https://github.com/truvity/audit) refuses a record whose actor is not the emitter that the transport names. The in-process drivers named the emitter `session`, so the writer refused their records.

## Decision

- The emitter name is `<component>@<scope>`, equal to `actor.user.uid`. The component and the scope are the values that the record is made from. There is no second setting. The name is made by the emitter's own `SenderName`, and a scope that the emitter refuses is refused when the flags are read, and by the chart.
- The drivers in the process (`--audit-nats`, `--audit-sqs`) set this name themselves.
- Over `--audit-socket` the transport driver beside session names the emitter, not session. The operator gives it the name `session@<scope>`.

## Consequences

- A change of `--audit-scope` changes the emitter name with it. A socket driver's name must be changed by hand.
- Records that an earlier release sent with `--audit-nats` or `--audit-sqs` carry the emitter `session`. The writer refuses them, whenever it reads them. Over `--audit-socket` they carry the name the driver gave them.
- session writes no record whose actor is a verified workload caller, and none of a gate's refusal: the actor is session itself in every record. The writer's `--workload-emitters` list needs no entry for session.

## Roads not taken

- **Let the writer accept `session`.** The emitter check holds one actor from writing as another, and the name with its scope is the rule of the writer.
- **A flag for the emitter name.** Two settings that must be equal can differ.
