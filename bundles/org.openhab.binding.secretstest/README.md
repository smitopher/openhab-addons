# Secrets Test Binding

This binding is for tests of the Secrets API only. It is not part of an openHAB release.

A Thing of the type `check` resolves its `secret` setting and compares the SHA-256 hash of the result with the setting `expectedSha256`.
It never logs or shows the secret.

Use test values only.
The `fingerprint` channel and the setting `expectedSha256` hold parts of an unsalted hash of the secret, so anyone with access to openHAB can guess a short secret, such as a PIN, from them.

## Thing Configuration

| Parameter        | Description                                                                                                          |
| ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `secret`         | A value or a reference, for example `${SECRET:openbao/test/router#password}`.                                        |
| `expectedSha256` | The hex SHA-256 of the expected value. Get it with `printf %s 'value' \| sha256sum`. Text after the hash is ignored. |
| `lastSaved`      | Set by the `save` channel.                                                                                           |

The Thing is `ONLINE` when the hash matches, or when `expectedSha256` is empty.
When the hash does not match, the Thing is `OFFLINE` with `CONFIGURATION_ERROR`. Compare the `fingerprint` channel with the first 8 digits of the expected hash.

## Channels

| Channel        | Type   | Description                                                                                                                                                                                          |
| -------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fingerprint`  | String | The first 8 hex digits of the SHA-256 of the resolved secret.                                                                                                                                        |
| `channelCheck` | String | The fingerprint of the `secret` in the channel configuration, followed by `match` or `mismatch` when the channel configuration has `expectedSha256`. `unresolved` when a reference does not resolve. |
| `save`         | Switch | `ON` writes the resolved configuration back with `updateConfiguration()` and sets `lastSaved`. The framework must store the reference again, not the value.                                          |

## Example

```java
Thing secretstest:check:router "Router secret" [ secret="${SECRET:openbao/test/router#password}", expectedSha256="9dca666eb54730714630d1519264a7bf1eeaad00b8f2edc90d3ecbfad928d163" ]
```

The hash is the SHA-256 of `correct-horse`.
