# Example files for the new draft pull requests

Small examples written to test CipherShift. Don't run or deploy them. They hold no real keys or addresses.

| Folder | What it shows |
| --- | --- |
| partner-api | The TLS version and the token method come from environment variables that Docker Compose sets. |
| orders-worker | One TLS version comes from a Kubernetes ConfigMap, and the other from a Secret. |
| login-check | Code that checks login tokens against a published key list, with a library that has ML-DSA. |
| login-check-old | The same code with an older library, and a package from outside the repository. |
| infra | A signing key in Terraform. |
