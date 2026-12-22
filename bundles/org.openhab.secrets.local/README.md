# Local Encryption

This add-on encrypts passwords and tokens in the configuration of Things and channels, so that you can share the configuration or keep it in Git.
It needs no server and no account.

An encrypted value looks like this, and openHAB decrypts it when it starts the Thing:

```java
Thing hue:bridge:1 [ password="${ENCRYPTED:local/v1:b5cf0504:ZGVmZ2hpamtsbW5v…}" ]
```

## Requirements

openHAB needs a place for the key that encrypts the values.
It finds a TPM on Windows and Linux and the Secure Enclave of a Mac by itself.
On other hosts, open Settings → Secrets in the Main UI and choose a backend:

- A hardware token with `pkcs11`, for example a YubiKey.
- The backend `software` on a host without such hardware, for example a Raspberry Pi.
  It is NOT SECURE: the key is a file in `userdata/secrets`, and anyone with a copy of the user data can read every secret.
  It protects only a configuration that you share without the user data.

The Secrets page shows the backend, the key and the next step.
Every action also has a command in the [console](https://www.openhab.org/docs/administration/console.html), and `openhab:local status` shows the same state there.

## Encrypt a Password in the Main UI

1. Open or add a Thing, and enter its password.
1. Leave `Encrypt when I save` on, and save the Thing.

The field then shows `Encrypted`, and `Replace` lets you enter a new password.
A password that was saved before you installed the add-on stays as it is until you enable `Encrypt when I save` for it.
Older backups of openHAB, for example in `userdata/jsondb/backup`, still contain such a password, so change the password on the device or service too.

If openHAB cannot encrypt the password, it does not save the Thing.
The Main UI does not encrypt a password that you type in the `Code` tab.

## Encrypt a Value for a File

1. Run `openhab:local encrypt` in the console with the UID of the Thing or channel and the name of the parameter.
   The Thing does not have to exist yet.
1. Type the value twice.
   The console does not show it.
1. Copy the complete `${ENCRYPTED:…}` value into the configuration, in the Main UI or in a file.

```text
openhab> openhab:local encrypt hue:bridge:1 password
Value: *************
Value again: *************
${ENCRYPTED:local/v1:b5cf0504:ZGVmZ2hpamtsbW5v…}
It works only for the parameter 'password' of 'hue:bridge:1'.
```

The first encrypted value creates the key.
A value works only for the parameter and the UID that you encrypted it for, so enter the password again when you copy or rename the Thing.

## Keep the Recovery Key

The key exists only on this host.
If the host fails, you can use the encrypted values on a new host only with the recovery key.

1. Open Settings → Secrets after you encrypted the first password, and select `Show the recovery key once`.
   In the console, run `openhab:local recovery`.
1. Write the recovery key down and keep it offline.
   openHAB shows it only once.

Anyone with the recovery key and your configuration can read every encrypted value.
The Main UI therefore asks for your password again, and shows or accepts the recovery key only over HTTPS or in a browser on the openHAB host.

On a new host, select `Restore a recovery key` on the Secrets page, or run `openhab:local restore`, before you encrypt a value there.
Things with encrypted values then start.
If the host already has another key, openHAB asks for a confirmation, because values of the other key do not work after that.

## Lost Recovery Key

The key itself still works on this host, so your Things continue to work.
To get a recovery key again, make a new key:

1. Select `Make a new key` on the Secrets page, or run `openhab:local reset`, and type `RESET`.
   Every existing `${ENCRYPTED:local/…}` value then becomes useless, and you cannot undo this.
1. Show the new recovery key and keep it offline.
1. Enter each password again.
   Do this at once: a Thing that runs stays online with its old value, but it fails when it or openHAB restarts.

A new key also helps when the host cannot open its key, for example after someone cleared the TPM.
If you still have the recovery key, restore it instead, because that keeps the values.

## Read-Only Backend (`systemd-creds`)

On Linux with a TPM, openHAB uses `systemd-creds` and cannot store the key itself, so root creates the key once.
The Secrets page shows commands to copy, and these steps do the same.
If your service has another name than `openhab`, use that name here. The commands on the page already contain it.

```shell
sudo mkdir -p /etc/credstore.openhab
head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=tpm2 \
    --name=org.openhab.secrets.local - /etc/credstore.openhab/org.openhab.secrets.local
sudo systemctl edit openhab
```

In the editor, add the credential to the service, and then restart openHAB:

```ini
[Service]
LoadCredentialEncrypted=org.openhab.secrets.local:/etc/credstore.openhab/org.openhab.secrets.local
```

Then show the recovery key as on other hosts.
To make a new key later, run the `systemd-creds` command again and restart openHAB, because openHAB cannot write the key there.

To restore a recovery key on such a host, seal it in place of the random key.
This command asks for the recovery key and does not show it:

```shell
read -rsp "Recovery key: " KEY && printf %s "$KEY" | tr -d ' -' | tr a-z A-Z | base32 -d | head -c 32 \
    | sudo systemd-creds encrypt --with-key=tpm2 --name=org.openhab.secrets.local - \
    /etc/credstore.openhab/org.openhab.secrets.local; unset KEY
```

## Keep the Configuration in Git

Encrypted values are safe in a public repository, but the key is not.
Never add `userdata/secrets` to a repository.
If your repository contains the user data, add this line to its `.gitignore`:

```text
userdata/secrets/
```

## Limitations

- openHAB decrypts values only in the configuration of Things and channels.
  It does not decrypt them in add-on settings, rules, persistence or transformations.
- The add-on does not resolve `${SECRET:…}` references.
  They need a secrets add-on with a store, such as OpenBao.
- Nothing shows the value again, so keep your passwords in a password manager.

## How It Works

The key has 256 random bits, and the platform secure storage of openHAB seals it.
The add-on encrypts each value with AES-256-GCM and a random nonce, and binds it to the UID and the parameter.
It pads each value to a multiple of 32 bytes, so that an encrypted value does not show the exact length of a password.
The part after `v1:` is the id of the key, so that the add-on can say which key a value needs.
