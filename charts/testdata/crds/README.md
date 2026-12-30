# The schemas of the custom resources

`hack/kubeconform.sh` checks the custom resources that the charts render against these. They are made from the CustomResourceDefinitions of the projects below, by `hack/crdschemas` (`just crd-schemas`), which holds the addresses and the digests. They are **changed**: one version of each definition, as a JSON schema, without the descriptions, and with every object closed to unknown fields.

| file | project | version |
|---|---|---|
| `monitoring.coreos.com_podmonitor_v1.json`, `monitoring.coreos.com_prometheusrule_v1.json` | [Prometheus Operator](https://github.com/prometheus-operator/prometheus-operator) | v0.96.0 |

These files, and only these, are under the [Apache License, Version 2.0](LICENSE), as the projects are; the rest of this repository is under the licence at its root.

- Prometheus Operator: CoreOS Project, Copyright 2015 CoreOS, Inc. This product includes software developed at CoreOS, Inc. (http://www.coreos.com/).

They are test data. The charts do not carry them, and do not install the definitions: the operators bring their own.
