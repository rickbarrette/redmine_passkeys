#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# Adding and removing your own passkeys on My account. Each change is emailed to the account, like Redmine does for
# two-factor and email changes, so a passkey added by someone else doesn't go unnoticed.
class MyPasskeysController < ApplicationController
  self.main_menu = false
  CHALLENGE_TTL = 5.minutes

  before_action :require_login
  # An admin signed in as someone else (redmine_impersonate) must not give themselves a way into that account
  before_action :deny_impersonation

  def options
    user = User.current
    handle = RedminePasskeys.user_handle(user)
    opts = RedminePasskeys.relying_party(request).options_for_registration(
      user: { id: handle, name: user.login, display_name: user.name },
      # The same device can't be added twice
      exclude: user.passkey_credentials.pluck(:external_id),
      # Stored on the device so the login page needs no username, and always unlocked by fingerprint, face or PIN
      authenticator_selection: { resident_key: 'required', require_resident_key: true, user_verification: 'required' },
      attestation: 'none'
    )
    session[:passkey_register] = { 'challenge' => opts.challenge, 'user_handle' => handle, 'at' => Time.now.to_i }
    no_store
    render json: opts.as_json
  end

  def create
    state = session.delete(:passkey_register)
    return failed unless state.is_a?(Hash) && state['user_handle'].present? &&
                         Time.now.to_i - state['at'].to_i <= CHALLENGE_TTL

    credential = WebAuthn::Credential.from_create(
      RedminePasskeys.credential_params(params, 'clientDataJSON', 'attestationObject'),
      relying_party: RedminePasskeys.relying_party(request)
    )
    credential.verify(state['challenge'], user_verification: true)
    name = params[:name].to_s.squish.truncate(60, omission: '').presence ||
           PasskeyCredential.default_name(request.user_agent)
    passkey = User.current.passkey_credentials.create!(external_id: credential.id, public_key: credential.public_key,
                                                       sign_count: credential.sign_count, name: name,
                                                       user_handle: state['user_handle'])
    notify(passkey, :add)
    flash[:notice] = l(:notice_passkey_added, name: passkey.name)
    render json: { id: passkey.id }, status: :created
  rescue WebAuthn::Error, ActionController::ParameterMissing, ArgumentError, TypeError => e
    logger.warn "Adding a passkey failed for '#{User.current.login}': #{e.class}: #{e.message}"
    failed
  rescue ActiveRecord::RecordInvalid, ActiveRecord::RecordNotUnique
    failed(l(:notice_passkey_already_added))
  end

  def destroy
    passkey = User.current.passkey_credentials.find_by(id: params[:id])
    return render_404 unless passkey

    passkey.destroy
    notify(passkey, :remove)
    flash[:notice] = l(:notice_passkey_removed, name: passkey.name)
    redirect_to my_account_path
  end

  private

  def deny_impersonation
    deny_access if session[:true_user_id].present?
  end

  def notify(passkey, change)
    Mailer.deliver_security_notification(
      passkey.user, User.current,
      title: :label_my_account, message: :"mail_body_security_notification_#{change}",
      field: :label_passkey, value: passkey.name, url: { controller: 'my', action: 'account' }
    )
  end

  def failed(message = l(:notice_passkey_add_failed))
    render json: { error: message }, status: :unprocessable_content
  end
end
