#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# Signing in with a passkey, from the login page: no username or password. The browser asks the phone or computer
# for a passkey, the person unlocks it (fingerprint, face or PIN), and it signs our challenge. That is both factors,
# so a two-factor code isn't asked for afterwards. The rest is Redmine's own login: a locked account can't sign in,
# "Stay logged in", a password that must be changed, and two-factor setup when it's required all work the same.
#
# A subclass of AccountController for its login helpers (the Stay logged in cookie) and its filters (open to
# anonymous visitors). Only the actions routed below are reachable.
class PasskeyLoginsController < AccountController
  # How long the browser has to answer, from showing the passkey prompt
  CHALLENGE_TTL = 5.minutes

  def options
    opts = RedminePasskeys.relying_party(request).options_for_authentication(user_verification: 'required')
    session[:passkey_login] = { 'challenge' => opts.challenge, 'at' => Time.now.to_i }
    no_store
    render json: opts.as_json
  end

  def create
    state = session.delete(:passkey_login)
    return failed unless state.is_a?(Hash) && Time.now.to_i - state['at'].to_i <= CHALLENGE_TTL

    credential = WebAuthn::Credential.from_get(
      RedminePasskeys.credential_params(params, 'clientDataJSON', 'authenticatorData', 'signature'),
      relying_party: RedminePasskeys.relying_party(request)
    )
    passkey = PasskeyCredential.find_by(external_id: credential.id)
    # Removed from Redmine but still on the device: the page asks the device to forget it
    return failed(unknown: credential.id) unless passkey

    user = passkey.user
    return failed unless user_handle_matches?(credential, passkey)

    credential.verify(state['challenge'], public_key: passkey.public_key, sign_count: passkey.sign_count,
                                          user_verification: true)
    passkey.update_columns(sign_count: credential.sign_count, last_used_at: Time.now)
    return failed(message: l(:notice_account_locked)) unless user.active?

    sign_in(user, keep_session: keep_session?(credential))
  rescue WebAuthn::Error, ActionController::ParameterMissing, ArgumentError, TypeError => e
    logger.warn "Passkey sign-in failed from #{request.remote_ip}: #{e.class}: #{e.message}"
    failed
  end

  private

  # The device says which account the passkey was made for. It must be the one saved with the passkey.
  def user_handle_matches?(credential, passkey)
    handle = credential.user_handle.to_s
    handle.present? && ActiveSupport::SecurityUtils.secure_compare(handle, passkey.user_handle.to_s)
  end

  # A passkey kept on this phone or computer stays signed in after the browser closes, until the admin's Session
  # expiration settings end it (see SessionPatch). One from another device (a phone's QR code, a security key) may
  # be signing in on a shared computer, so it ends with the browser unless Stay logged in was ticked.
  def keep_session?(credential)
    credential.authenticator_attachment == 'platform'
  end

  # As AccountController#successful_authentication, answering the page's script instead of redirecting
  def sign_in(user, keep_session:)
    logger.info "Successful authentication for '#{user.login}' with a passkey from #{request.remote_ip} at #{Time.now.utc}"
    back_url = validate_back_url(params[:back_url].to_s)
    self.logged_user = user
    session[RedminePasskeys::SessionPatch::KEY] = true if keep_session
    user.update_last_login_on!
    set_autologin_cookie(user) if params[:autologin].to_s == '1' && Setting.autologin?
    call_hook(:controller_account_success_authentication_after, { user: user })
    update_sudo_timestamp!
    render json: { redirect: back_url || my_page_path }
  end

  def failed(message: l(:notice_passkey_failed), unknown: nil)
    logger.warn "Failed passkey sign-in from #{request.remote_ip} at #{Time.now.utc}"
    render json: { error: message, unknown_credential: unknown }.compact, status: :unprocessable_content
  end
end
