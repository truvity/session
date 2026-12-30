# SessionSiteNotServed

Critical. One site is not served by at least one server, so its requests are answered 503, or 404 `no_site`. Act now. [Go to the steps](#4-steps).

## 1. Purpose

At the end, every server serves every site.

This alert is for an installation of several sites. It says that for 10 minutes a server ran while `session_site_up` of one site was 0. A **site** is one website behind session, with its own site file. A server loads its sites when it starts.

| Answer | Cause |
| --- | --- |
| 503 `site_unavailable` | The site file was read, but its policy document, a key or an issuer failed |
| 404 `no_site` | The site file could not be read at all, so the server does not know the host |

A server that can serve no site does not start: then [SessionDown](sessiondown.md) fires.

## 2. Preconditions

- The chart `session` made the installation.
- You may read pods, logs, ConfigMaps and restart the Deployment.
- You can change the site files, which come from `config.documents`, `config.existingConfigMap` or `config.appConfig`.
- In the commands, `NAMESPACE` and `RELEASE` are those of the Helm release. `NAME` is the name of session's Deployment: `RELEASE` when the release name contains `session`, and `RELEASE-session` otherwise.

## 3. Before you start

| Trap | What it looks like |
| --- | --- |
| A repair takes effect only at a start | The alert stays after the file is fixed |
| Other replicas may still serve the site | Failures come and go |
| A server with a site not served does not watch that site's signing pairs | [SessionSigningPairsEnding](sessionsigningpairsending.md) is quiet for it |
| A signed site file is refused | `site files are plain YAML; signed site files were removed` |

## 4. Steps

### Step 1: Read why

```sh
kubectl -n NAMESPACE logs -l app.kubernetes.io/instance=RELEASE,app.kubernetes.io/component=server --tail=-1 --prefix | grep 'site not served'
```

Sample output:

```text
[pod/session-7c9d8b5f4-4kq2m/session] {"time":"2027-01-12T03:02:11Z","level":"ERROR","msg":"site not served","site":"wiki","host":"wiki.example.com","error":"EXAMPLE"}
```

The `error` field says what is wrong. The line is written at the start of the server. If the log was rotated away, `kubectl -n NAMESPACE rollout restart deploy/NAME` writes it again. Do that only after you checked that the other pods serve the site.

This step only reads.

### Step 2: Repair the cause

| The error names | Do this |
| --- | --- |
| The site file | Check it with `session check`, below |
| The policy document | Restore a document that loads. See [policy](../../policy.md) |
| A key | Look at the key's policy, the role and `keys.rootInstallation`, or the key service |
| An issuer | Check that it answers from the cluster, and the egress rules |

To check site files (plain YAML), run the program of your release:

```sh
session check --site site-docs.yaml --site site-wiki.yaml
```

Sample output:

```text
2 site files ok
```

It also finds a host or a name that is used twice. Roll back a file change by restoring the previous file.

### Step 3: Make the servers load it

With `config.documents`, `helm upgrade` with your values rolls the pods by itself. With your own ConfigMap or AppConfig, restart:

```sh
kubectl -n NAMESPACE rollout restart deploy/NAME
kubectl -n NAMESPACE rollout status deploy/NAME
```

A new pod becomes ready when it serves at least one site, so a ready pod does not prove the repair. The old pods stay until new ones are ready. Roll back with `helm -n NAMESPACE rollback RELEASE REVISION`, not across a change of `keys.wraps`, `keys.entries` or `keys.dataKeys`.

### Step 4: Check every new server

```sh
kubectl -n NAMESPACE port-forward deploy/NAME 9090:9090
curl -s http://127.0.0.1:9090/metrics | grep '^session_site_up'
```

Run the second command in another terminal. Sample output:

```text
session_site_up{site="docs"} 1
session_site_up{site="wiki"} 1
```

This shows one pod. Forward to each pod of the Deployment in turn (`kubectl -n NAMESPACE port-forward POD 9090:9090`).

## 5. Afterwards

- The alert ends when no server has the site at 0.
- Open a page of the site and sign in.
- If the site's signing pairs were not made while it was down, check [SessionSigningPairsEnding](sessionsigningpairsending.md).
- If a new site file was the cause, add `session check` to your pipeline.

Sources: [the rule](../../../charts/session/templates/prometheusrule.yaml), [sites](../../sites.md#what-to-look-at).
