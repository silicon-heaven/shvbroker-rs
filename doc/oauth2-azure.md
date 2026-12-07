# OAuth2 Azure Authentication

The `oauth2-azure` workflow lets an SHV client authenticate a user through Microsoft Entra ID. The client performs the
OAuth flow and obtains an access token. The broker advertises the OAuth settings and receives that token. This
description separates the workflow response, login request, and broker-side processing. In `shvbroker-rs`, the broker
does not handle the browser flow, exchange an authorization code, or refresh the Entra access token.

## Workflows format

When Azure is configured and Entra ID support is enabled, a `workflows` request includes an entry similar to:

```json
{
  "type": "oauth2-azure",
  "clientId": "<application-client-id>",
  "authorizeUrl": "<authorization-endpoint>",
  "tokenUrl": "<token-endpoint>",
  "scopes": ["<scope>", "..."]
}
```

These OAuth settings should be configurable by the broker operator. The client uses them to perform the OAuth flow and
obtain an access token.

## Login format

After obtaining an access token, the client submits it as a [`TOKEN` login](https://silicon-heaven.github.io/shv-doc/rpcmethods/login.html#token-login-type) with the `oauth2-azure:` prefix:

```json
{
  "login": {
    "type": "TOKEN",
    "token": "oauth2-azure:<access-token>"
  }
}
```

The broker resolves the user during broker-side processing.

## Broker-side processing

Access-token validation and identity and group resolution are implementation-defined. `shvbroker-rs` performs these
operations by sending the access token as a bearer token to the following Microsoft Graph endpoints:

1. `GET https://graph.microsoft.com/v1.0/me`, from which it reads the `mail` field. This value becomes the SHV username. `shvbroker-rs` requires `mail` and does not fall back to another identity field.
2. `GET https://graph.microsoft.com/v1.0/me/transitiveMemberOf`, from which it keeps entries whose `@odata.type` is `#microsoft.graph.group` and collects their `id` values.

For this approach, `shvbroker-rs` requires the `User.Read` and `openid` scopes. It does not independently decode or
validate the access token; it relies on Microsoft Graph accepting it. Graph request or response failures prevent the
Azure login from completing.

In `shvbroker-rs`, Entra group object IDs are mapped to broker role names through the `group_mapping` configuration.
Each entry pairs a group ID with a list of role names. For every returned group ID that matches an entry, the broker
adds that entry’s roles. All matching entries contribute roles. If no roles are produced, login is rejected.

Azure-authenticated users do not need a local user record. The broker adds the user’s `mail` value to the base-role list
alongside the roles mapped from Entra groups. If user-specific access is needed, define a local role named after the
user’s email address. The broker’s regular role and access rules determine the user’s permissions.
