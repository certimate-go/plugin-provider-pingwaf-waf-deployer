# PingWAF site certificate deployment

Use the PingWAF console URL (for example, `https://waf.example.com:9080`), a local account email, and its password. Complete the initial password change in PingWAF first. Keep TLS verification enabled when the server has a trusted certificate.

- **Automatic matching** replaces every visible certificate with the same ordered DNS SAN list. PingWAF lowercases names and removes duplicates. A partial match does not qualify. By default a miss creates one unbound certificate. Bind it to a site in PingWAF, or turn off creation to fail on a miss.
- **Replace by ID** updates one or more certificate UUIDs separated by semicolons. A failed update stops the batch. Fix the reported ID or permissions and rerun to apply the same certificate to the entire list.

Creating an unbound certificate requires an administrator. To replace the console's own HTTPS certificate, install the PingWAF Console plugin alongside this one and reuse the same credentials.

Run `make test` and `make build` with Go 1.27.4.

[PingWAF certificate API](https://github.com/shuaiZend/PingWAF/blob/v0.33.37/pingwaf-server/src/api/ssl.rs) · [Logo source](https://www.pingwaf.com/favicon.svg)
