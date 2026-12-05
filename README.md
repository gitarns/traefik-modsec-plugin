# traefik-modsec-plugin

Traefik middleware that checks each request with the
[OWASP Core Rule Set](https://coreruleset.org/) through the
[traefik-modsec](https://github.com/gitarns/traefik-modsec) service, then
denies it or passes it on. Written in Go with the standard library only;
Traefik runs it in its Yaegi interpreter. It speaks the service's
[protocol v1](https://github.com/gitarns/traefik-modsec/blob/main/docs/protocol.md).

## Installing it in Traefik

As a plugin Traefik downloads (from a release tag, through the
[plugin catalog](https://plugins.traefik.io); static configuration):

```yaml
experimental:
  plugins:
    modsec:
      moduleName: github.com/gitarns/traefik-modsec-plugin
      version: v0.1.0
```

Or as a local plugin, with this repository's files at
`/plugins-local/src/github.com/gitarns/traefik-modsec-plugin` in the Traefik
container (a volume, an init container, or the Traefik chart's
`experimental.localPlugins` with `type: inlinePlugin`):

```yaml
experimental:
  localPlugins:
    modsec:
      moduleName: github.com/gitarns/traefik-modsec-plugin
```

Traefik reads plugins at startup; changes need a restart.

Recommended on the entry points that use the plugin:

```yaml
entryPoints:
  websecure:
    http:
      encodeQuerySemicolons: true
```

Without it Traefik forwards `;` in queries as `&`, so the backend splits
arguments differently from what the WAF inspected ([conformance](https://github.com/gitarns/traefik-modsec/blob/main/docs/conformance.md)).

The Helm chart can create the `Middleware` objects (values `middlewares.items`,
[operations](https://github.com/gitarns/traefik-modsec/blob/main/docs/operations.md)).

Middleware (Kubernetes CRD; the file provider takes the same keys under
`http.middlewares.<name>.plugin.modsec`):

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {name: waf}
spec:
  plugin:
    modsec:
      serviceUrl: http://traefik-modsec.waf.svc:8080
      tokenFile: /etc/traefik-modsec/token
      failMode: open
```

## Configuration

| Key | Default | |
|---|---|---|
| `serviceUrl` | required | the service, without `/v1/check` |
| `policy` | service default | policy name |
| `timeoutMs` | `100` | check budget (connect + answer), then `failMode` |
| `failMode` | `open` | `open`: pass the request; `closed`: 503 |
| `maxBodyBytes` | `1048576` | body bytes inspected; the backend always gets the whole body |
| `bodyOverflow` | `truncate` | larger bodies: `truncate` (inspect the first `maxBodyBytes`), `skip` (headers only), `reject` (413) |
| `skipPaths` | | path prefixes not checked at all |
| `skipMethods` | | methods not checked at all |
| `skipContentTypes` | | media type prefixes whose body is not inspected (headers still are) |
| `tokenFile` | | shared token, sent as `X-Waf-Token` |
| `clientIpSource` | `remoteAddr` | or `header:<Name>`, e.g. `header:X-Forwarded-For` |
| `clientIpHops` | `1` | with a header source: n-th address from the right (1 = added by the nearest proxy) |
| `denyBody` | `json` | `json` (`{"error":"request blocked","id":…}`), `html`, `empty` |
| `forwardScoreHeader` | | header carrying `<inbound>/<threshold>` to the backend; any client-supplied value is removed |
| `requestIdHeader` | `X-Request-Id` | request id; generated and set when absent |

Behaviour worth knowing:

- **Truncated bodies.** With `truncate`, an attack after the first
  `maxBodyBytes` is not seen (tested end to end in the service repository). Keep the service's
  `WAF_BODY_LIMIT` at least `maxBodyBytes`.
- **Content types.** CRS rule 920420 denies content types outside its
  allow-list (`tx.allowed_request_content_type`): `text/plain` and
  `application/octet-stream` bodies are blocked unless the policy allows them.
- **Deny responses** carry the request id, never rule details. The service's
  audit event has the same `id`.
- **Failures** (timeout, connection error, non-200) are logged to Traefik's
  stderr at most once every 10 seconds per middleware.

## Yaegi notes

- Standard library only; tests run under both `go test` and `yaegi test`
  (see Development).
- Yaegi v0.16.3 mistypes method values (`t.Cleanup(srv.Close)`,
  `DialContext: dialer.DialContext`): wrap them in closures.

## Development

```sh
gofmt -l . && go vet ./... && go test -race ./...
go run github.com/traefik/yaegi/cmd/yaegi@v0.16.3 test .   # as Traefik runs it
```

CI also runs the service repository's end-to-end checks (Traefik v3.7.13,
this plugin, the service from `main`). The service repository pins the plugin
commit its own tests use (`plugin.lock`); to test a local checkout there, set
`PLUGIN_DIR=/path/to/traefik-modsec-plugin`.

## Licence

Apache-2.0.
