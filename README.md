# tokenry

A forward-auth backend that checks tokens, and the one endpoint that issues
them. Any proxy that can ask a subrequest and act on its status will do; the
deployment below is nginx. A token names a user and an app they use it from --
`alice` + `app` -- so revoking one app is one line and a restart.

```
  nginx
   |-- location /          auth_request --->  /run/tokenry/<instance>.sock
   |     proxy_pass <the protected service>     GET /verify
   |     the client's own three headers          200, empty
   |                                             401 otherwise
   `-- location = /tokens  (client cert) --->  the same socket
         X-Tokenry-User overwritten from CN      POST /tokens
```

The client sends all three headers and the token is what proves the other two.
A 200 is the whole answer: nothing is handed back, because nginx already holds
the user and the app id in the request it forwards on. It clears the token from
that request, so the protected service never sees it.

```http
X-Tokenry-User:  alice
X-Tokenry-AppId: app
X-Tokenry-Token: docs_...
```

One instance per protected service: `tokenry@<instance>.socket`, config at
`/etc/tokenry/<instance>.conf`, token file and socket under the instance name.
`DynamicUser=` gives each instance its own uid and `StateDirectory=tokenry/%i`
its own directory, so one instance cannot read another's tokens.

Four dependencies -- `tiny_http`, `sha2`, `base64`, `configparser` -- and one
source file. No async runtime, no database, no argument parser, no cli.

## Configuration

Ini, read by `configparser` case-sensitively -- the token file carries base64url
digests and user names, and the default lowercases both keys and section names.
The same format as the token file, so one library reads both. An unknown key is
an error at start.

```ini
# /etc/tokenry/docs.conf
token_prefix = docs_
token_file   = /var/lib/tokenry/docs/tokens
```

The token file, written by the service -- hence no spaces and no stable order. A
section is a user, a line is one of their grants:

```ini
[Anna Muster]
laptop=z44_dDOmiG-1IB24QG4O7NTWEZjl_62dmuX1bIFerBY
phone.2=8-sMVfSzgzNtdJWIJLFgYSLJCeuHEA6GGRj6wdbD4DQ

[svc-indexer]
ci=ST39cD_ZAdn5fHCQbqTGIU_zkO1FTyH3xodeFpo2pAY
```

Issuing again for the same user and app id replaces that line, which is how a
token is rotated: the previous one stops verifying at once, no restart needed.

The value is the token's SHA-256 as unpadded base64url. The section is
`X-Tokenry-User` and the key is `X-Tokenry-AppId`, so verification is a lookup
and an app id is unique per user by construction. The three header names are
fixed, not configurable, and nothing is sent back.

## The HTTP surface

| | | |
|---|---|---|
| `GET /verify` | `X-Tokenry-User`, `X-Tokenry-AppId`, `X-Tokenry-Token` | `200`, empty, else `401` |
| `POST /tokens` | `X-Tokenry-User`, `X-Tokenry-AppId` | `201`, body is the token, else `403`/`400` |

Neither route reads a request body, and **a request may carry each of the three
headers only once** -- two copies would let this service check one value while
the upstream reads the other, so a repeat is a `401` on a verify and a `400` on
an issue.

One `401` answers every failure on the verify path -- a header missing, empty,
repeated or outside its charset, a token that does not start with
`token_prefix`, no such user or app id, a digest that does not match -- with an
empty body and no `WWW-Authenticate`: the token is not in `Authorization`, so
advertising `Bearer` would name a scheme this does not accept. A `500` means an
issue could not be written; a token file that cannot be read, cannot be parsed,
holds a key with no digest or holds the same grant twice fails the start
instead, where `systemctl start` reports it. Any other path is `404` and any
other method `405`, both of which `auth_request` treats as a refusal. Nothing
answers `200` without a stored line behind it.

Two consequences worth stating plainly:

- **The prefix is checked, so changing `token_prefix` invalidates every token
  issued under the old one.** It used to be cosmetic.
- **A token is a grant, not a credential for everything its user has.**
  `alice`/`app` presented as `alice`/`other`, or as `bob`/`app`, is a `401`.

Users are printable ASCII up to 128 bytes, without `:`, `[`, `]`, `#` or `;`.
A user is a section header in the token file: the first three would make one
ambiguous, and `#` or `;` start a comment, so a name carrying one writes a file
the parser refuses -- the instance would not start again and every grant in it,
its only copy, would be unreachable. A CA that issues such a CN has its
certificates refused here instead. App ids are alphanumerics, `-`, `_` and `.`,
up to 64, unique per user.

## Issuing, listing, revoking

```sh
# issue -- the endpoint, through the certificate-gated location
curl --cert me.pem -X POST -H 'X-Tokenry-AppId: laptop' \
     https://docs.example.org/tokens

# use
curl -H 'X-Tokenry-User: alice' -H 'X-Tokenry-AppId: laptop' \
     -H "X-Tokenry-Token: $token" https://docs.example.org/

# list
cat /var/lib/tokenry/docs/tokens

# revoke: delete the line under that user's section, then restart
$EDITOR /var/lib/tokenry/docs/tokens
systemctl restart tokenry@docs
```

Revoking is an edit, not a one-liner: `laptop=` appears under every user who
has that app id, so a `sed` that matches the key alone revokes all of them.
Delete the line under the right section. A user whose last line goes leaves an
empty `[section]` behind, which is harmless -- it holds no grants and the next
issue writes it back out as it found it.

**A deleted line does not take effect until the instance is restarted.** The
file is read once, at startup, and the grants are held in memory from then on;
`systemctl restart tokenry@docs` is what makes a revocation real. A revoked
token that goes on working is the worst thing this service could do, so treat
the restart as part of revoking, not as a tidy-up afterwards.

For the same reason, **an edit made while the instance runs is lost at the next
issue**, not merely raced: an issue writes the whole file out from what is held
in memory, which does not include the edit. Stop the instance, edit, start it.

Two cosmetic consequences of that rewrite, neither a fault:

- **Comments and blank lines do not survive an issue.** The file is the
  service's to format, not a document to annotate.
- **The order changes.** The parser holds sections and their lines in hash maps,
  so each rewrite emits them in a different order. Nothing reads the order.

The directory is under `/var/lib/private`, so this is root's work.

## Setting up an instance

```sh
install -m 0644 /usr/share/doc/tokenry/tokenry.conf.example \
    /etc/tokenry/docs.conf
$EDITOR /etc/tokenry/docs.conf
systemctl enable --now tokenry@docs.socket
```

Then the vhost, from `/usr/share/doc/tokenry/nginx.conf.example`. Four things it
must get right, and the file says why:

- **The issuing location must overwrite `X-Tokenry-User` with the CN**, with
  `proxy_set_header X-Tokenry-User $client_user;`. Without it the certificate is
  checked and then ignored, and whoever can reach that location mints tokens for
  any user. On a verify the client's own header is right: the token proves it.
- **`location /` must clear `X-Tokenry-Token`**, with
  `proxy_set_header X-Tokenry-Token "";`. The user and the app id are what the
  upstream is meant to learn; the token is not, and nginx forwards it otherwise
  -- into the upstream's logs. With that line the upstream never sees it.
- **Do not cache the `auth_request` result.** A cached pass outlives a
  revocation.
- **`ssl_verify_client optional`, not `on`** -- the verify path must not ask for
  a certificate, since an api client has only its token.
- **Set `X-Tokenry-User` and `X-Tokenry-AppId` from their own values in
  `location /`**, with `proxy_set_header X-Tokenry-User $http_x_tokenry_user;`
  and the app-id equivalent. That collapses a client's duplicate headers into
  the one value the gate checked.
- **Revoking a certificate is not revoking a token.** A lost laptop needs its
  line deleted and the instance restarted; a departing person needs both.

## Who may issue

The socket is `root:http`, mode `0660`, and that group is the whole of the
authorization for issuing. The certificate check lives in the vhost, so
**anything in group `http` can connect to the socket directly and `POST /tokens`
with a user of its own choosing** -- no certificate involved. The example vhost
is nginx's and `http` is the account Arch's nginx runs as.

So do not run a protected upstream as `http`. A service behind this gate that
shares the proxy's group can mint itself a token for any user, which is the one
way the whole arrangement comes apart. Give the upstream its own account, and if
the proxy is not Arch's nginx, override `SocketGroup=` with a drop-in rather
than widening the group.

## Building the package

```sh
cd packaging/arch && makepkg -rsi
```

`build()` checks that `Cargo.toml` and `pkgver` agree; `check()` runs the tests.
