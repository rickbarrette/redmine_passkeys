#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

require File.expand_path('../../../test/test_helper', __dir__)
require 'webauthn/fake_client'

module PasskeyTestHelper
  ORIGIN = 'http://www.example.com'.freeze

  def fake_client
    @fake_client ||= WebAuthn::FakeClient.new(ORIGIN)
  end

  def post_json(path, body = {})
    post path, params: body.to_json, headers: { 'CONTENT_TYPE' => 'application/json', 'ACCEPT' => 'application/json' }
  end

  # Adds a passkey on My account for whoever is signed in, as the browser would
  def add_passkey(name: 'Test phone', user_verified: true)
    post_json '/my/passkeys/options'
    challenge = JSON.parse(response.body)['challenge']
    post_json '/my/passkeys', credential: fake_client.create(challenge: challenge, user_verified: user_verified),
                              name: name
  end

  # Signs in with the fake device's passkey. user_handle is what the device stores for the account.
  def passkey_sign_in(user, user_verified: true, user_handle: user.passkey_credentials.pick(:user_handle), attachment: nil,
                      extra: {})
    post_json '/passkeys/login/options'
    challenge = JSON.parse(response.body)['challenge']
    assertion = fake_client.get(challenge: challenge, user_verified: user_verified,
                                user_handle: Base64.urlsafe_decode64(user_handle))
    assertion['authenticatorAttachment'] = attachment if attachment
    post_json '/passkeys/login', { credential: assertion }.merge(extra)
  end

  def json
    JSON.parse(response.body)
  end
end
