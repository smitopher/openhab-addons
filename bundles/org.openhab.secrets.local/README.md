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

- A hardware token with `pkcs11`, for example a YubiKey. See [Use a YubiKey on Linux](#use-a-yubikey-on-linux).
- The backend `software` on a host without such hardware, for example a Raspberry Pi.
  It is NOT SECURE: the key is a file in `userdata/secrets`, and anyone with a copy of the user data can read every secret.
  It protects only a configuration that you share without the user data.
  If you change to hardware later, make a new key on the Secrets page.
  Also give your devices new passwords, because an older backup still opens the old key and the old passwords.

The Secrets page shows the backend, the key and the next step.
The recovery key, a restore and a reset need HTTPS or a browser on the openHAB host.
If a reverse proxy serves the Main UI, let it send the header `X-Forwarded-Proto`, so that openHAB knows whether the browser uses HTTPS.

Every action also has a command in the [console](https://www.openhab.org/docs/administration/console.html), and `openhab:local status` shows the same state there.

## Encrypt a Password in the Main UI

1. Open or add a Thing, and enter its password.
1. Leave `Encrypt when I save` on, and save the Thing.

The field then shows `Encrypted`, and `Replace` lets you enter a new password.
A password that was saved before you installed the add-on stays as it is until you enable `Encrypt when I save` for it.
Older backups of openHAB, for example in `userdata/jsondb/backup`, still contain such a password, so change the password on the device or service too.

If openHAB cannot encrypt the password, for example because the YubiKey is not plugged in, it does not save the Thing.
To save the password unencrypted anyway, enable `Save without encryption`.
The Main UI can notice this only while the add-on runs, or when you replace an encrypted password.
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

## Use a YubiKey on Linux

openHAB can keep its key on a YubiKey 5 with the backend `pkcs11`.
The commands are for Ubuntu and Debian, and for a service that runs as the user `openhab`.

1. Install the smart card service and the YubiKey tools, and then plug in the YubiKey:

   ```shell
   sudo apt install pcscd ykcs11 yubikey-manager
   sudo systemctl restart systemd-udevd
   ```

1. If the YubiKey is new, change its factory PIN `123456`, its factory PUK `12345678` and its management key.
   The PUK unlocks the YubiKey after three wrong PINs, so write it down.

   ```shell
   sudo ykman piv access change-pin
   sudo ykman piv access change-puk
   sudo ykman piv access change-management-key --algorithm AES256 --protect
   ```

1. Look at `sudo ykman piv info`.
   If slot 9D is in use, stop here.
   The next step replaces its key, and nothing can bring the old key back.
1. Create a key and its certificate in slot 9d.
   With this touch policy, openHAB can start when nobody is there.

   ```shell
   sudo ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy NEVER 9d /root/9d.pem
   sudo ykman piv certificates generate --subject "CN=openHAB" --valid-days 3650 9d /root/9d.pem
   sudo rm /root/9d.pem
   ```

1. Allow openHAB to use the smart card service.
   Without this rule, only a person who is logged in at the host can use it.
   Save the rule as `/etc/polkit-1/rules.d/50-openhab-pcscd.rules`:

   ```javascript
   polkit.addRule(function(action, subject) {
       if ((action.id == "org.debian.pcsc-lite.access_pcsc" || action.id == "org.debian.pcsc-lite.access_card")
               && subject.user == "openhab") {
           return polkit.Result.YES;
       }
   });
   ```

1. Give openHAB the PIN, because it logs in to the YubiKey at every start.
   This command asks for the PIN and does not show it:

   ```shell
   read -rsp "PIN: " PIN && printf %s "$PIN" | sudo sh -c 'umask 077; cat > /etc/openhab-yubikey.pin'; unset PIN
   sudo chown openhab:openhab /etc/openhab-yubikey.pin
   ```

   On a host with a TPM, openHAB refuses a PIN file.
   Seal the PIN with the TPM there, as the description of the setting `PKCS#11 PIN Credential` explains.
1. Open Settings → Secrets → Settings in the Main UI, and enter these values:

   | Setting           | Value                                    |
   |-------------------|------------------------------------------|
   | Backend           | `PKCS#11 token (YubiKey PIV, HSM)`       |
   | PKCS#11 Library   | `/usr/lib/x86_64-linux-gnu/libykcs11.so` |
   | PKCS#11 Key Alias | `X.509 Certificate for Key Management`   |
   | PKCS#11 PIN File  | `/etc/openhab-yubikey.pin`               |

   On a Raspberry Pi with a 64-bit system, the library is in `/usr/lib/aarch64-linux-gnu`.

The Secrets page then shows `A hardware token`.
If it does not, the log of openHAB names the cause.
Each start with a wrong PIN uses one of the three attempts, so correct the PIN before you restart openHAB.

Things that run stay online when you remove the YubiKey.
After you plug it in again, restart openHAB or save the settings again.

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
