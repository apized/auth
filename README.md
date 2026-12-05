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
