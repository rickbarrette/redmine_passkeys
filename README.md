# Redmine passkeys

Passwordless sign-in for Redmine 7 with passkeys (WebAuthn). People sign in with their phone's or computer's fingerprint, face or PIN. They don't type a username, password or two-factor code.

## What it does

* **Login page:** a **Sign in with a passkey** button. Where the browser supports it, passkeys are also offered when the username field is tapped (autofill).
* **My account › Passkeys:** add a passkey for this device (optionally named), see when each one was last used, and remove them.
* **Administration › Users › edit:** admins see a user's passkeys and can remove one, for example for a lost phone.
* **Email:** the account gets Redmine's security notification whenever a passkey is added or removed.

## How it fits with Redmine's own login

* A passkey sign-in is the whole login. Passkeys are always created and used with user verification (fingerprint, face or PIN), so they count as two factors and the two-factor code isn't asked for.
* Everything else follows Redmine's login: locked accounts can't sign in, **Stay logged in** works, `back_url` is validated, a required password change still applies, and a user who must set up two-factor authentication is still asked to.
* A passkey on the device being used (`authenticatorAttachment` `platform`) keeps the sign-in after the browser closes: the session cookie gets an end date (Redmine's **Session maximum lifetime**, or a year without one), renewed on each page. Redmine still ends the session on the server at its maximum lifetime and inactivity timeout. A passkey from another device (a phone's QR code, a security key) ends with the browser unless **Stay logged in** is ticked.
* Passwords and two-factor codes keep working as the fallback.
* Passkeys are discoverable (stored on the device), so the login page needs no username. The user handle stored in a passkey is random (one per account) and saved with each passkey, so it doesn't reveal the user's ID or login, and passkeys keep working when the server is rebuilt or its `secret_key_base` changes.
* A passkey belongs to the host it was added on (the relying party ID is the request host). Passkeys added on a test server don't work on production.
* When someone signs in with a passkey that was removed in Redmine, the page asks the browser to forget it (`PublicKeyCredential.signalUnknownCredential`, where supported).
* An admin signed in as someone else (redmine_impersonate) can't add passkeys to that account.

## Requirements

* Redmine 7.0 or later, served over HTTPS (browsers only allow passkeys on secure sites).
* The `webauthn` gem (installed by `bundle install` from the plugin's Gemfile).

## Install

```sh
cd plugins
git clone https://github.com/rickbarrette/redmine_passkeys.git
cd ..
bundle install
bundle exec rake redmine:plugins:migrate NAME=redmine_passkeys RAILS_ENV=production
```

Restart Redmine.

## Tests

```sh
bundle exec rake redmine:plugins:test NAME=redmine_passkeys
```

The tests use the webauthn gem's fake authenticator, so registration and sign-in are checked with real signatures.

## License

MIT
