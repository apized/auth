# Tenant support — future work

**Status: desired, not implemented.** The previous uncommitted attempt was removed; this document records intent, not an accepted design or a shipped capability.

## Goal

Support multiple tenants in the auth service and its UI, while preserving existing installations through a default tenant. Users should be able to authenticate in the appropriate tenant; platform administrators should be able to manage tenants and work in a selected tenant. Tenant data and credentials must not leak across tenants.

## Intended outcomes

- Existing data and clients continue to work in a default tenant without requiring a tenant selector.
- Requests can select a tenant, with invalid or unauthorized selections rejected. A header such as `X-Tenant` was explored; its exact contract is not yet a decision.
- Usernames can be unique within a tenant rather than globally, once authentication and all relevant lookups are safely tenant-scoped.
- Tenant-scoped users, roles and credentials remain isolated, including relationship writes, password resets, API keys and passkeys.
- The UI supports tenant-aware login and administration, with an appropriate way for a platform administrator to select a tenant.
- Tenant isolation is enforced by the server, not by UI controls or client-supplied tenant identifiers alone.

## Questions to settle before implementation

- Who is a platform administrator, how is that authority provisioned securely, and which tenant-management operations are required?
- What is the selection contract for API clients, browser sessions and OAuth redirects? How should an existing session behave when logging in to another tenant?
- Should tenant selection persist after a browser reload? How should active writes and one-time secrets behave during a switch?
- How should audit records and OAuth providers be scoped? Existing default-tenant behavior should not be silently lost.
- What migration and rollout strategy safely backfills existing data and avoids changing username uniqueness before every relevant lookup is scoped?
- Which Apized framework mechanisms can enforce isolation centrally, avoiding per-resource custom code without leaving generated CRUD, bulk operations, relationships or MCP paths unprotected?

## Evidence required

Use a disposable PostgreSQL database to test fresh installation and upgrades with existing data. Verify default compatibility, tenant-local login (including a browser carrying another tenant's cookie), tenant switching, authorized and forbidden CRUD and relationship changes, and isolation of credentials and audit data. Exercise the real UI and server together with at least two tenants and distinct identities. Test startup provisioning and rollback behavior, and document unsupported flows explicitly before release.
