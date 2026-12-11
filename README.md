# auth

## API keys

`POST /apiKeys` creates a key for the authenticated user. Administrators with the
`*` permission can instead create a key for a selected user with
`POST /users/{userId}/apiKeys` and a JSON body such as `{"name":"Deployment"}`.
API-key credentials cannot create or revoke credentials. The create response
contains the secret in `key` only once; store it securely. Subsequent reads do
not return the secret. Creating a key is not idempotent; retrying may create
another key.

Administrators can list a user's keys using
`GET /apiKeys?search=userId=<userId>` and revoke one with `DELETE /apiKeys/{id}`.

## Cross-origin access (CORS)

Browser clients call this service cross-origin with credentials. Two settings matter, and both
are easy to get wrong:

- **`ALLOWED_ORIGINS`** is the only supported knob. It is a regex matched against the request
  origin, e.g. `^https://([a-zA-Z0-9-]+[.])*example[.]dev(:[0-9]+)?$`. The default accepts
  nothing but the configured frontend origin, so **every environment must set it**.
- **`allow-credentials` is set in code** (`application.yml`), because Micronaut 5 defaults it to
  `false` while Micronaut 4 defaulted it to `true`. Turning it off breaks every authenticated
  browser call.

Do **not** configure CORS through `MICRONAUT_SERVER_CORS_CONFIGURATIONS_*` environment variables.
Micronaut consumes `..._CONFIGURATIONS_ALL_ALLOW_CREDENTIALS` as a map key `all-allow` rather
than as the `allow-credentials` property of the `all` configuration, so the variable silently
*adds* a second configuration that accepts any origin. Micronaut matches CORS configurations by
origin, so that phantom entry then echoes `Access-Control-Allow-Origin` for every caller. The
only visible symptom is a stray `Access-Control-Allow-Origin` header, which most tests miss.

At startup the service logs each resolved configuration, e.g.

```
CORS configuration 'all': origins=^https://auth-web[.]example[.]dev$ credentials=true
```

More than one such line means a stray configuration exists. The service also refuses to start
when any configuration accepts arbitrary origins.
