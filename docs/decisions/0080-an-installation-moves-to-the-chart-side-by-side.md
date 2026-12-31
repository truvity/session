# 0080. An installation moves to the chart side by side

Status: proposed (the deployment's review is open)
Date: 2026-12-31

## Context

An operator may run session from manifests of their own and want the chart. The names and selector labels of those objects are not the chart's. A Deployment's selector cannot be changed, and Helm refuses to take over an object that it did not make. A move must not stop the service or lose sessions.

Sessions, signing pairs and data keys are in the store and under the keys, not in the Kubernetes objects. Two sets of pods with the same settings can use them at once, as two replicas do. A ring is written only when it is unchanged since it was read, so two minters may run.

## Decision

| Subject | Choice |
| --- | --- |
| The way | The chart is installed beside what runs, under another release name, on the same store, keys and ServiceAccounts. Traffic moves by one change of a Service's selector, or of the gateway's backend. The [page](../how-to/move-to-the-chart.md) says how |
| Names and selectors | The chart's stay as they are. No value sets selector labels or the names of single objects |
| What the chart adds | Optional values for what manifests of one's own often do: a projected ServiceAccount token for NATS, egress rules of the server and of the minter apart, DNS egress to given addresses, the minter's `backoffLimit`, `timeZone` and `startingDeadlineSeconds`, `maxUnavailable`, and `commonLabels`. Unset, the chart renders what it rendered before |

## Consequences

- A move needs room for both sets of pods for a while.
- The objects have new names. What names them (a gateway's backend, a dashboard, an alert, a policy outside the manifests) follows.
- An operator whose own selectors are only the name label sets `nameOverride`, and keeps it.
- Going back is possible until the old objects are removed.
- The procedure is tried on a test cluster, not on a real installation. The page says what was not tried.

## Roads not taken

| Road | Why not |
| --- | --- |
| Values for the selector labels and for each object's name, so that the chart takes the objects over | Every name and label would be a setting that the chart, its alerts, its notes and its tests have to carry for ever. The selector must still be byte for byte the old one, and Helm needs the objects marked as its own by hand. A mistake is found when the apply replaces what serves |
| Delete the old objects and install the chart | It stops the service |
| Let the chart adopt the objects of the old manifests | It works only when the names match, and they need not |
