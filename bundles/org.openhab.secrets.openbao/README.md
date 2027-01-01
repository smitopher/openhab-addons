# OpenBao Secrets

This add-on keeps the secrets of openHAB in [OpenBao](https://openbao.org), so that configuration files hold references instead of passwords.

- `${SECRET:…}` reads a value from the KV version 2 engine of OpenBao.
- `${ENCRYPTED:openbao/…}` holds a value that the Transit engine of OpenBao encrypted. The key never leaves OpenBao.

The add-on has two modes:

- **Embedded** (the default): openHAB runs its own OpenBao server on this host and sets it up by itself.
  See [Embedded Mode](#embedded-mode).
- **External**: openHAB connects to an OpenBao server that you run.
  The add-on uses only the API that OpenBao shares with HashiCorp Vault, so Vault may also work, but it is not tested.

## Requirements

- **Platform secure storage.**
  openHAB logs in to OpenBao with an AppRole, and hardware must protect its `secret_id`.
  openHAB finds a TPM or a Secure Enclave by itself.
  On other hosts, set a backend in Settings → System Services → Secrets Platform Storage, for example a YubiKey with `pkcs11`.
  The backend `software` is NOT SECURE: anyone with a copy of the user data can read every secret.
  If you change to hardware later, [reset](#reset) the embedded server.
  Also give your devices new passwords, because an older backup still opens the old ones.
  Without a backend, the add-on does not start.
- **An OpenBao server with TLS** in external mode.
  openHAB accepts `http` only for a server on the same host.

## Embedded Mode

Embedded mode is the default, so the add-on starts its server as soon as you install it, also before you change a setting.
The add-on does everything that [Configure OpenBao](#configure-openbao) and [Enroll openHAB](#enroll-openhab) describe for external mode:

1. It uses the `bao` program from the setting `baoPath`, or else `bao` from the `PATH`.
   Without either, it downloads OpenBao 2.7.4 from GitHub and refuses the download if its SHA-256 hash differs from the hash in the add-on.
1. It runs `bao server` on `127.0.0.1`, on the port from the setting `port` and the next one.
   The server keeps its data in `userdata/openbao`, encrypted by OpenBao.
1. It connects to the server with TLS, and trusts only the certificate that it creates for the server at each start of the add-on.
   So another program on that port never receives the unseal key or a login.
   OpenBao reads the private key of the certificate from the file `userdata/openbao/server.key`, which only the account of openHAB can read.
   openHAB deletes this file when the server answers, usually after a few seconds.
1. On the first start, it initializes OpenBao, and creates the KV and Transit engines, the Transit key, a policy and an AppRole for openHAB.
   It also enables a login with a user name and a password for people, and then revokes the root token.
1. The server writes an audit log to `userdata/openbao/audit.log`.
   The log records each request, with hashes in place of secret values.
   OpenBao does not rotate the log, so the log grows with each request.
   While OpenBao cannot write the log, for example on a full disk, it refuses every request.
1. On every start, it unseals OpenBao without a person.

openHAB keeps the unseal key and the AppRole credentials in `userdata/openbao/state.sealed`.
If openHAB stops during the first start before it has saved this file, the next start begins again with an empty OpenBao.
A key in the platform secure storage encrypts that file, so the file is useless on other hardware, in a backup too.
With a writable backend (`pkcs11`, `cng` or `secure-enclave`), the add-on creates that key on the first start.
With `systemd-creds`, which is read-only, root seals the key once.
The Main UI shows the commands for your host under Settings → Secrets.
They do the same as these steps:

```shell
sudo mkdir -p /etc/credstore.openhab
head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=tpm2 \
    --name=org.openhab.secrets.openbao.embedded - /etc/credstore.openhab/org.openhab.secrets.openbao.embedded
sudo systemctl edit openhab
```

In the editor, add the credential to the service, and then restart openHAB:

```ini
[Service]
LoadCredentialEncrypted=org.openhab.secrets.openbao.embedded:/etc/credstore.openhab/org.openhab.secrets.openbao.embedded
```

If another program uses one of the two ports, for example a second openHAB on the same host, the add-on does not start OpenBao and reports the port.
Choose another `port` in the settings then.

### The Recovery Key

On the first start, openHAB keeps a copy of the unseal key as the recovery key.
Show it once in the Main UI under Settings → Secrets, and keep it offline, for example on paper or in a password manager.
The [console](https://www.openhab.org/docs/administration/console.html) shows it too:

```shell
openhab:openbao recovery
```

Both delete openHAB's copy, so you see the key only once.
Until then, openHAB logs a warning at every start.
The recovery key opens the OpenBao data when the hardware that seals the key of embedded mode is lost.
A restore on other hardware with the recovery key is not available yet.

### Manage Secrets in the Console

In embedded mode, no person has a token for OpenBao.
Until the Main UI has a page for secrets, manage them with these commands in the [console](https://www.openhab.org/docs/administration/console.html).
The commands also work in external mode.

| Command                                     | Result                                                                  |
|---------------------------------------------|-------------------------------------------------------------------------|
| `openhab:openbao put <name>`                | Stores a value, which you can then use as `${SECRET:openbao/<name>}`.   |
| `openhab:openbao remove <name>`             | Deletes a secret.                                                       |
| `openhab:openbao list`                      | Shows the names of the secrets, but not their values.                   |
| `openhab:openbao encrypt <UID> <parameter>` | Shows an `${ENCRYPTED:}` value for one parameter of a Thing or channel. |

The `put` and `encrypt` commands ask for the value two times, and they do not show what you type.
So the value is not on the command line, in the console history or in a log.

### The Web UI

The setting `webUi` enables the OpenBao web UI at `https://127.0.0.1:8210/ui`.
While the web UI runs, the settings page of the add-on shows a link to it.
The browser warns about the certificate, because openHAB creates it itself and makes a new one at each start of the add-on.
Before you log in, compare the SHA-256 fingerprint that the browser shows for the certificate with the one in the log of openHAB.
If they differ, another program answers, so do not enter your password.
The server listens only on `127.0.0.1`, so the web UI is not on the network.
From another computer, open an SSH tunnel to the openHAB host, for example `ssh -L 8210:127.0.0.1:8210 openhab-host`.

To log in, you need a user of OpenBao.
Select **Add a login** on the settings page of the add-on while the web UI runs.
This needs HTTPS or a browser on the openHAB host, and it asks for your openHAB password.

You can also add a user in the console:

```shell
openhab:openbao user alice
```

The command asks for the password two times, and it does not show what you type.
Run the command again to change the password.
In the web UI, select the method **Userpass**.
A user can read, write and delete the secrets of openHAB and encrypt values, but a user cannot decrypt an `${ENCRYPTED:}` value.

An embedded server that alpha 3 or older created has no login for people.
The `user` command then names the reset, which creates the server again.

### Reset

A reset deletes every secret of the embedded server, its recovery key and its audit log.
The command asks you to type `RESET`:

```shell
openhab:openbao reset
```

The add-on then starts an empty OpenBao server.
With a writable backend, the add-on also replaces the key of embedded mode.
With `systemd-creds`, the key that root sealed stays.
Show the new recovery key with `openhab:openbao recovery`.
Store the secrets again, and encrypt the `${ENCRYPTED:}` values again.

## Configure OpenBao

Run these commands as an OpenBao administrator.
They use the default mounts and names of the add-on.

Enable the engines, and create a Transit key with key derivation.
A dev server (`bao server -dev`) already has KV version 2 at `secret/`, so leave out the first command there.

```shell
bao secrets enable -version=2 -path=secret kv
bao secrets enable transit
bao write -f transit/keys/openhab derived=true
```

The `derived=true` setting is required.
OpenBao then derives a key for each Thing parameter, so a ciphertext that is copied to another parameter does not decrypt.

Create the policy for openHAB.
It permits the secrets under `secret/openhab/` and the use of one Transit key, but it does not permit openHAB to change keys or policies.

```shell
bao policy write openhab - <<'EOF'
path "secret/data/openhab/*" {
  capabilities = ["create", "read", "update", "patch", "delete"]
}
path "secret/metadata/openhab/*" {
  capabilities = ["read", "list", "delete"]
}
path "transit/encrypt/openhab" {
  capabilities = ["update"]
}
path "transit/decrypt/openhab" {
  capabilities = ["update"]
}
EOF
```

Create the AppRole, and read its `role_id`:

```shell
bao auth enable approle
bao write auth/approle/role/openhab token_policies=openhab token_ttl=1h token_max_ttl=4h secret_id_num_uses=0
bao read -field=role_id auth/approle/role/openhab/role-id
```

openHAB logs in again when its token expires, so the `secret_id` must permit more than one login (`secret_id_num_uses=0`).

## Enroll openHAB

openHAB needs the `secret_id` of the AppRole once.
How it gets the `secret_id` depends on the platform storage backend.

### Backends That openHAB Can Write To (`pkcs11`)

1. Create a `secret_id` in a response-wrapped token that is valid for 10 minutes:

   ```shell
   bao write -wrap-ttl=10m -f auth/approle/role/openhab/secret-id
   ```

1. In the settings of the add-on, enter the `role_id` and the `wrapping_token` from the output.

openHAB unwraps the token, logs in once to check the `secret_id`, and seals the `secret_id` with the platform storage.
It then removes the wrapping token from its settings.
A wrapping token works only once, so nobody else can unwrap the `secret_id` after openHAB uses it.
If somebody unwrapped the token first, openHAB logs an error, and you must revoke all `secret_id` values of the role and start again.

### Read-Only Backends (`systemd-creds`)

openHAB cannot write to `systemd-creds`, so root seals the `secret_id`.
Enter the address and the `role_id` first.
The Main UI then shows the commands for your host under Settings → Secrets, and they ask for the `secret_id`.
If the `bao` program is on the host, these commands do the same without showing you the `secret_id`:

```shell
sudo install -d -m 0755 /etc/credstore.openhab
bao write -field=secret_id -f auth/approle/role/openhab/secret-id \
  | sudo systemd-creds encrypt --with-key=tpm2 --name=org.openhab.secrets.openbao - /etc/credstore.openhab/org.openhab.secrets.openbao
sudo systemctl edit openhab   # add: LoadCredentialEncrypted=org.openhab.secrets.openbao:/etc/credstore.openhab/org.openhab.secrets.openbao
sudo systemctl restart openhab
```

### Test of the Connection

When the add-on starts in external mode, it logs in to OpenBao and encrypts a test value with the Transit key.
Settings → Secrets shows the problem if one of the two fails, and the add-on then tests again while the page asks for the state.

OpenBao locks an AppRole for 15 minutes after five refused logins, for each client that uses the role.
So openHAB waits 20 minutes before it repeats a login that OpenBao refused.
To try at once, enter a new wrapping token, or restart openHAB after root sealed a new `secret_id`.

### Replace the `secret_id`

Enroll again with a new `secret_id`.
The new value replaces the old one in the platform storage.
Then destroy the old `secret_id` in OpenBao.

## Settings

| Setting         | Default    | Description                                                                                            |
| --------------- | ---------- | ------------------------------------------------------------------------------------------------------ |
| `mode`          | `embedded` | `embedded` runs a server in openHAB, `external` connects to your server.                               |
| `url`           | ---------- | The address of the server, for example `https://openbao.example.org:8200`.                             |
| `caCertificate` | ---------- | The PEM certificate of the CA that signed the server certificate. Empty: the Java trust store is used. |
| `namespace`     | ---------- | The OpenBao namespace of the engines and the AppRole. Empty: the root namespace.                       |
| `roleId`        | ---------- | The `role_id` of the AppRole.                                                                          |
| `wrappingToken` | ---------- | A single-use token that wraps a new `secret_id`. openHAB removes it after the enrollment.              |
| `kvMount`       | `secret`   | The mount of the KV version 2 engine.                                                                  |
| `kvPathPrefix`  | `openhab`  | The path in the KV engine under which openHAB keeps its secrets.                                       |
| `transitMount`  | `transit`  | The mount of the Transit engine.                                                                       |
| `transitKey`    | `openhab`  | The name of the Transit key. The key must have `derived=true`.                                         |
| `baoPath`       | ---------- | Embedded mode: the path of the `bao` program. Empty: `bao` from the `PATH`, or a pinned download.      |
| `port`          | `8210`     | Embedded mode: the port of the server on `127.0.0.1`. The server also uses the next port.              |
| `webUi`         | `false`    | Embedded mode: serves the OpenBao web UI on `127.0.0.1`.                                               |

In embedded mode, the add-on ignores `url`, `caCertificate`, `namespace`, `roleId` and `wrappingToken`.
A change of a setting restarts the add-on.

## Use Secrets in Things

### `${SECRET:}` References

A reference names a secret under the prefix:

| Reference                                | Reads                                                   |
| ---------------------------------------- | ------------------------------------------------------- |
| `${SECRET:router}`                       | the field `value` of `secret/openhab/router`            |
| `${SECRET:router#password}`              | the field `password` of `secret/openhab/router`         |
| `${SECRET:openbao/router}`               | the same as `${SECRET:router}`, with the provider named |
| `${SECRET:openbao/home/router#password}` | the field `password` of `secret/openhab/home/router`    |

- A reference without `#` reads the field `value`, or the only field of a secret that has one field.
- A field that holds a JSON object or a list resolves to its JSON text.
- A user name and its password belong in one secret with the fields `username` and `password`. A certificate and its key use `certificate`, `private_key` and optionally `ca_chain`.
- Names have path segments of letters, digits, `.`, `_` and `-`, separated by `/`.
- openHAB reads the text before the first `/` as the provider id. A name with a `/` therefore needs the provider id, for example `${SECRET:openbao/home/router}`. Without it, openHAB looks for a provider named `home`.
- A name with other characters, such as a space, never resolves. openHAB reports it as a missing secret.
- Write a secret with the OpenBao CLI, for example `bao kv put -mount=secret openhab/router value=…`, or with the web UI of OpenBao.

### Logins That OpenBao Creates

In external mode, OpenBao can create a login for openHAB in a database, an LDAP server or RabbitMQ.
The login ends by itself, so nobody has to change its password.
OpenBao ships the database and RabbitMQ engines, but the LDAP engine is a plugin that you install on the server. openHAB was not tested with the LDAP engine.
Write `lease:` and the path of the credentials after the provider id:

| Reference                                                   | Reads                                                                       |
| ----------------------------------------------------------- | --------------------------------------------------------------------------- |
| `${SECRET:openbao/lease:database/creds/iot#username}`       | the user name of a new login from the role `iot` of the database engine     |
| `${SECRET:openbao/lease:database/creds/iot#password}`       | the password of the same login                                              |
| `${SECRET:openbao/lease:database/static-creds/iot#password}` | the current password of a permanent login that the database engine rotates |
| `${SECRET:openbao/lease:ldap/static-cred/iot#password}`     | the same for the LDAP engine                                                |

- All references to one path share one login. openHAB keeps it only in memory.
- openHAB renews a login in time. When OpenBao does not extend it any more, openHAB gets a new login and restarts the Things that use it.
  These Things are offline for a moment, so give the role a long `max_ttl`, for example 30 days.
- After a permanent login gets a new password, openHAB reads it within a few seconds and restarts the Things that use it.
  If you rotate the password by hand before its time, disable these Things, wait for more than a minute, and enable them again.
- openHAB ends a login about a minute after the last Thing stops using it, and also when openHAB stops.

This example creates logins in PostgreSQL.
The user `openbao` in PostgreSQL needs the right to create roles, and the role `iot_users` has the rights that openHAB needs.

```shell
bao secrets enable database
bao write database/config/home plugin_name=postgresql-database-plugin allowed_roles=iot \
  connection_url='postgresql://{{username}}:{{password}}@db.example.org:5432/iot' username=openbao password=…
bao write database/roles/iot db_name=home default_ttl=1h max_ttl=720h \
  creation_statements="CREATE ROLE \"{{name}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE iot_users;"
```

Add the path to the policy of openHAB, next to the paths in [Configure OpenBao](#configure-openbao):

```hcl
path "database/creds/iot" {
  capabilities = ["read"]
}
```

OpenBao ends a login together with the token that created it.
With the AppRole above, each login therefore ends after 4 hours, the `token_max_ttl`.
Set a `token_period` instead, so that openHAB can renew its tokens:

```shell
bao write auth/approle/role/openhab token_policies=openhab token_period=1h secret_id_num_uses=0
```

### `${ENCRYPTED:}` Values

An encrypted value is bound to one parameter of one Thing or channel.
The context is the UID, a `/` and the parameter name, for example `hue:bridge:1/password`.

To encrypt a value with the OpenBao CLI:

```shell
read -rs VALUE
bao write -field=ciphertext transit/encrypt/openhab \
  plaintext="$(printf %s "$VALUE" | base64)" \
  context="$(printf %s 'hue:bridge:1/password' | base64)"
```

Put the result into the configuration as `${ENCRYPTED:openbao/vault:v1:…}`.

A person or a CI job that only creates encrypted values needs only this policy:

```hcl
path "transit/encrypt/openhab" {
  capabilities = ["update"]
}
```

### Rotate the Transit Key

```shell
bao write -f transit/keys/openhab/rotate
```

Old ciphertext still decrypts after a rotation.
To move a value to the new key version, rewrap it with its context.
Rewrapping does not reveal the plaintext:

```shell
bao write -field=ciphertext transit/rewrap/openhab \
  ciphertext='vault:v1:…' context="$(printf %s 'hue:bridge:1/password' | base64)"
```

Then replace the value in the configuration.

## Manage Secrets in the OpenBao Web UI

In embedded mode, enable the web UI and add a user as [The Web UI](#the-web-ui) describes.

openHAB keeps its secrets under `secret/openhab/` with the default settings.
openHAB shows no secret values.
To see a value, sign in to the web UI of OpenBao as a person, with your own policy.

## Limits

- openHAB logs in only with an AppRole. TLS certificate authentication with a key in hardware needs a core API that does not exist yet.
- The wrapping token is stored in plaintext in the settings until openHAB uses it, usually for a few seconds. It works only once and expires after its `wrap-ttl`.
- openHAB reads a secret when a Thing is initialized. A changed secret reaches the Thing when the Thing is initialized again. Only the logins that OpenBao creates or rotates reach a running Thing.
- The add-on supports the KV version 2 and Transit engines, and in external mode the logins of the database, LDAP and RabbitMQ engines.
- Embedded mode cannot yet restore its data on other hardware with the recovery key.
- Embedded mode runs one OpenBao server for openHAB. A person signs in with a password only, because embedded mode has no MFA yet.
