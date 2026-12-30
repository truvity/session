# Uninstall session

At the end, session is gone from the cluster. The data and the keys stay, until you remove them by hand.

## Before you start

- **Decide what protects the app without session.** A route with no check is open. A route whose check points at a removed service answers 503.
- A change of the check on a live route has a [window with no check](../proxies.md#changing-the-policy-of-a-live-route-leaves-it-unchecked-for-a-while). Before you remove the check, take the app away, or put another sign-in in front of it and see that it refuses.

## Steps

1. Remove the check and the `/_session/` route from your proxy. The app now has no sign-in from session.
2. Remove the service, with its pods and CronJob:

    ```sh
    helm uninstall session -n session
    ```

3. Remove what `session-infra` made, if you installed it. **If ACK must delete the table too, do not run this command yet:** ACK needs the chart still installed. Follow [delete the table with ACK](#remove-the-data-and-the-keys-for-good), which uninstalls the chart, and go on with step 4.

    ```sh
    helm uninstall session-infra -n session
    ```

4. Remove the client at your issuer.

## Check that it worked

```sh
kubectl -n session get pods
helm list -n session
```

No `session` pod and no release is listed.

## What stays after an uninstall

`helm uninstall` of `session-infra` removes the roles and their associations. It **leaves everything that holds data or a key**: the table, the keys, their aliases and the PostgreSQL cluster. Installing again with the same release name and namespace takes the objects back.

There is no backup. When a store is lost, everybody signs in again and `session mint` makes new pairs ([stop the servers first](../choose-installation.md#when-the-store-is-lost)). A restored copy would bring back sessions that were signed out.

**Argo CD** takes Helm's `helm.sh/resource-policy: keep` as "do not delete with the application" only. It would still prune an object that is no longer rendered: after a change of `store.type`, of `clusterName` or of the release name. For the PostgreSQL cluster that means its volumes. So these objects also carry `argocd.argoproj.io/sync-options: Prune=false,Delete=false`. Argo CD then shows a left object as out of sync until you remove it by hand.

When an ACK object is gone, its AWS resource is still there (`deletion-policy: retain`), but ACK does not take it back by itself:

- The next sync makes a new `Table` object, which ACK refuses until `store.dynamodb.adopt: true`.
- **A new `Key` object makes a new key**, and its `Alias` is refused, because the old key still has that name. Turn `aws.keys.create` off and name the old keys, or adopt them as below.

## Remove the data and the keys for good

**This cannot be undone.** Without the root no signing pair opens. Without the wrapping key no session does.

| What | How |
| --- | --- |
| The PostgreSQL cluster | `kubectl -n session delete cluster.postgresql.cnpg.io/session-infra-db`: this deletes its volumes too |
| The table, by hand | Delete the `Table` object, which leaves the table in AWS. Then `aws dynamodb update-table --table-name session --no-deletion-protection-enabled` and `aws dynamodb delete-table --table-name session` |
| A key | Delete the `Alias` and `Key` objects, which leaves both in AWS. Then `aws kms delete-alias` and `aws kms schedule-key-deletion` (7 to 30 days) |

Or let ACK delete the table, **with all its data**, while the chart is still installed:

1. Upgrade with `store.dynamodb.deletionProtection: false`.
2. Wait until this prints `false`:

    ```sh
    aws dynamodb describe-table --table-name session --query Table.DeletionProtectionEnabled
    ```

3. Uninstall, mark the object for deletion, and delete it:

    ```sh
    helm uninstall session-infra -n session
    kubectl -n session annotate tables.dynamodb.services.k8s.aws/session-infra services.k8s.aws/deletion-policy=delete --overwrite
    kubectl -n session delete tables.dynamodb.services.k8s.aws/session-infra
    ```

## Take over what exists in AWS

- A table: `store.dynamodb.adopt: true` with its name. ACK then changes it to what the chart says. It must have the chart's keys, `pk` and `sk`, both binary.
- A key: name it in `aws.keys` and leave it where it is. To have ACK manage it, apply an object of your own, outside the chart, with ACK's [adoption annotations](https://aws-controllers-k8s.github.io/docs/guides/adoption/): `services.k8s.aws/adoption-policy: adopt`, `services.k8s.aws/adoption-fields: '{"keyID": "..."}'` and `services.k8s.aws/deletion-policy: retain`.
