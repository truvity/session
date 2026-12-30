# The schemas of the custom resources

`hack/kubeconform.sh` checks the custom resources that the charts render against these. They are made from the CustomResourceDefinitions of the projects below, by `hack/crdschemas` (`just crd-schemas`), which holds the addresses and the digests. They are **changed**: one version of each definition, as a JSON schema, without the descriptions, and with every object closed to unknown fields.

| file | project | version |
|---|---|---|
| `monitoring.coreos.com_podmonitor_v1.json`, `monitoring.coreos.com_prometheusrule_v1.json` | [Prometheus Operator](https://github.com/prometheus-operator/prometheus-operator) | v0.96.0 |
| `dynamodb.services.k8s.aws_table_v1alpha1.json` | [ACK, dynamodb-controller](https://github.com/aws-controllers-k8s/dynamodb-controller) | v1.17.1 |
| `iam.services.k8s.aws_role_v1alpha1.json` | [ACK, iam-controller](https://github.com/aws-controllers-k8s/iam-controller) | v1.14.0 |
| `eks.services.k8s.aws_podidentityassociation_v1alpha1.json` | [ACK, eks-controller](https://github.com/aws-controllers-k8s/eks-controller) | v1.29.2 |
| `kms.services.k8s.aws_key_v1alpha1.json`, `kms.services.k8s.aws_alias_v1alpha1.json` | [ACK, kms-controller](https://github.com/aws-controllers-k8s/kms-controller) | v1.9.0 |
| `postgresql.cnpg.io_cluster_v1.json` | [CloudNativePG](https://github.com/cloudnative-pg/cloudnative-pg) | v1.31.0 |

These files, and only these, are under the [Apache License, Version 2.0](LICENSE), as the projects are; the rest of this repository is under the licence at its root.

- Prometheus Operator: CoreOS Project, Copyright 2015 CoreOS, Inc. This product includes software developed at CoreOS, Inc. (http://www.coreos.com/).
- ACK: Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
- CloudNativePG: Copyright © contributors to CloudNativePG, established as CloudNativePG a Series of LF Projects, LLC.

They are test data. The charts do not carry them, and do not install the definitions: the operators bring their own.
