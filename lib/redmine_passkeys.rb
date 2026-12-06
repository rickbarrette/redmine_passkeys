#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

require 'webauthn'

module RedminePasskeys
  def self.setup
    RedminePasskeys::Hooks
    RedminePasskeys::DocsHookListener
    User.include RedminePasskeys::UserPatch
  end

  # The site the passkeys belong to. A passkey only works on the host it was added on, so ones added on a test
  # server never sign in on production.
  def self.relying_party(request)
    WebAuthn::RelyingParty.new(
      id: request.host,
      allowed_origins: [request.base_url],
      name: Setting.app_title.presence || 'Redmine',
      encoding: :base64url
    )
  end

  # The browser's answer, checked for the fields the webauthn gem reads: it fails with NoMethodError on missing ones
  def self.credential_params(params, *response_fields)
    credential = params.require(:credential)
    credential = credential.to_unsafe_h if credential.respond_to?(:to_unsafe_h)
    raise ArgumentError, 'credential is not an object' unless credential.is_a?(Hash)

    response = credential['response']
    valid = %w[id rawId type].all? { |f| credential[f].is_a?(String) } && response.is_a?(Hash) &&
            response_fields.all? { |f| response[f].is_a?(String) }
    raise ArgumentError, 'credential is incomplete' unless valid

    credential
  end

  # The user ID stored in the passkey: derived from the account but not its number or login, so a passkey doesn't
  # reveal who it belongs to
  def self.user_handle(user)
    digest = OpenSSL::HMAC.digest('SHA256', Rails.application.secret_key_base, "redmine_passkeys:user:#{user.id}")
    Base64.urlsafe_encode64(digest, padding: false)
  end
end
