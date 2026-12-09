#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

require File.expand_path('../test_helper', __dir__)

class PasskeysTest < Redmine::IntegrationTest
  include PasskeyTestHelper

  fixtures :users, :email_addresses, :user_preferences, :roles, :members, :member_roles, :projects,
           :enabled_modules, :trackers, :projects_trackers, :issue_statuses, :issues

  def setup
    # Passkeys aren't fixtures: start from none, whatever an earlier browser check left behind
    PasskeyCredential.delete_all
    ActionMailer::Base.deliveries.clear
  end

  def jsmith
    User.find_by(login: 'jsmith')
  end

  def register_for_jsmith
    log_user('jsmith', 'jsmith')
    add_passkey
    assert_response :created
    reset!
  end

  def test_login_page_has_the_passkey_button
    get '/login'
    assert_select '#passkey-login[hidden] .passkey-login-button'
  end

  def test_adding_a_passkey
    log_user('jsmith', 'jsmith')
    assert_difference -> { jsmith.passkey_credentials.count } do
      add_passkey(name: 'My phone')
    end
    assert_response :created
    passkey = jsmith.passkey_credentials.last
    assert_equal 'My phone', passkey.name
    mail = ActionMailer::Base.deliveries.last
    assert_not_nil mail
    assert_includes mail.to, 'jsmith@somenet.foo'
    assert_includes mail.text_part.body.to_s, 'My phone'

    get '/my/account'
    assert_select '#my-passkeys .passkey-item', text: /My phone/
  end

  def test_adding_needs_user_verification
    log_user('jsmith', 'jsmith')
    assert_no_difference -> { PasskeyCredential.count } do
      add_passkey(user_verified: false)
    end
    assert_response :unprocessable_content
  end

  def test_adding_without_a_challenge_fails
    log_user('jsmith', 'jsmith')
    post_json '/my/passkeys', credential: fake_client.create, name: 'x'
    assert_response :unprocessable_content
  end

  def test_adding_needs_login
    post_json '/my/passkeys/options'
    assert_response :forbidden
  end

  def test_default_name_from_the_browser
    log_user('jsmith', 'jsmith')
    post_json '/my/passkeys/options'
    challenge = json['challenge']
    post '/my/passkeys', params: { credential: fake_client.create(challenge: challenge, user_verified: true) }.to_json,
                         headers: { 'CONTENT_TYPE' => 'application/json',
                                    'HTTP_USER_AGENT' => 'Mozilla/5.0 (Linux; Android 14) Chrome/130.0 Mobile Safari/537.36' }
    assert_response :created
    assert_equal 'Android · Chrome', jsmith.passkey_credentials.last.name
  end

  def test_sign_in_with_a_passkey
    register_for_jsmith
    passkey_sign_in(jsmith, extra: { back_url: 'http://www.example.com/issues/1' })
    assert_response :success
    assert_equal '/issues/1', json['redirect']
    assert_equal jsmith.id, session[:user_id]
    assert_not_nil jsmith.passkey_credentials.first.last_used_at
    get '/my/page'
    assert_response :success
  end

  def test_sign_in_survives_a_new_secret_key_base
    register_for_jsmith
    # As if the container was rebuilt without a fixed SECRET_KEY_BASE
    new_secret = SecureRandom.hex(64)
    Rails.application.define_singleton_method(:secret_key_base) { new_secret }
    begin
      passkey_sign_in(jsmith)
    ensure
      Rails.application.singleton_class.remove_method(:secret_key_base)
    end
    assert_response :success
    assert_equal jsmith.id, session[:user_id]
  end

  def test_a_second_passkey_shares_the_accounts_user_handle
    log_user('jsmith', 'jsmith')
    add_passkey(name: 'One')
    @fake_client = WebAuthn::FakeClient.new(PasskeyTestHelper::ORIGIN)
    add_passkey(name: 'Two')
    assert_response :created
    assert_equal 1, jsmith.passkey_credentials.distinct.count(:user_handle)
  end

  def test_sign_in_redirects_to_my_page_by_default
    register_for_jsmith
    passkey_sign_in(jsmith)
    assert_equal '/my/page', json['redirect']
  end

  def test_sign_in_ignores_an_outside_back_url
    register_for_jsmith
    passkey_sign_in(jsmith, extra: { back_url: 'https://evil.example.net/' })
    assert_equal '/my/page', json['redirect']
  end

  def test_sign_in_skips_the_two_factor_code
    register_for_jsmith
    jsmith.update_columns(twofa_scheme: 'totp', twofa_totp_key: 'P7EIZLIWXJNKY7F6MJXXU6BEB4NEVQ2F')
    assert jsmith.reload.twofa_active?
    passkey_sign_in(jsmith)
    assert_response :success
    assert_equal jsmith.id, session[:user_id]
  end

  def test_sign_in_still_asks_to_set_up_required_two_factor
    register_for_jsmith
    with_settings twofa: '2' do
      passkey_sign_in(jsmith)
      assert_equal '1', session[:must_activate_twofa]
    end
  end

  def test_stay_logged_in
    register_for_jsmith
    with_settings autologin: '7' do
      passkey_sign_in(jsmith, extra: { autologin: '1' })
    end
    assert cookies['autologin'].present?
  end

  def session_cookie
    Array(response.headers['Set-Cookie']).join("\n").lines.grep(/\A_redmine_session=/).first.to_s
  end

  def test_a_passkey_on_this_device_keeps_the_session_after_the_browser_closes
    register_for_jsmith
    passkey_sign_in(jsmith, attachment: 'platform')
    assert_match(/expires=/i, session_cookie)
    assert cookies['autologin'].blank?

    get '/my/page'
    assert_response :success
    assert_match(/expires=/i, session_cookie, 'renewed on each page')
  end

  def test_a_passkey_from_another_device_ends_with_the_browser
    register_for_jsmith
    passkey_sign_in(jsmith, attachment: 'cross-platform')
    assert_equal jsmith.id, session[:user_id]
    assert_no_match(/expires=/i, session_cookie)
    assert cookies['autologin'].blank?
  end

  # Redmine's test environment turns off its session expiration checks
  def with_session_checks
    Rails.application.config.redmine_verify_sessions = true
    yield
  ensure
    Rails.application.config.redmine_verify_sessions = false
  end

  def test_a_kept_session_still_ends_at_the_session_lifetime
    register_for_jsmith
    with_session_checks do
      with_settings session_lifetime: '60' do
        passkey_sign_in(jsmith, attachment: 'platform')
        expires = Time.httpdate(session_cookie[/expires=([^;]+)/i, 1])
        assert_in_delta 60.minutes.from_now, expires, 5

        # Kept busy, so only the lifetime ends it: Redmine on the server, whatever the browser still holds
        travel 31.minutes
        get '/my/page'
        assert_response :success
        travel 30.minutes
        get '/my/page'
        assert_redirected_to %r{/login}
      end
    end
  end

  def test_a_kept_session_still_ends_at_the_inactivity_timeout
    register_for_jsmith
    with_session_checks do
      with_settings session_timeout: '30' do
        passkey_sign_in(jsmith, attachment: 'platform')
        travel 31.minutes do
          get '/my/page'
          assert_redirected_to %r{/login}
        end
      end
    end
  end

  def test_sign_in_needs_user_verification
    register_for_jsmith
    passkey_sign_in(jsmith, user_verified: false)
    assert_response :unprocessable_content
    assert_nil session[:user_id]
  end

  def test_sign_in_with_a_locked_account_fails
    register_for_jsmith
    jsmith.lock!
    passkey_sign_in(jsmith)
    assert_response :unprocessable_content
    assert_equal I18n.t(:notice_account_locked), json['error']
    assert_nil session[:user_id]
  end

  def test_sign_in_with_another_accounts_user_handle_fails
    register_for_jsmith
    passkey_sign_in(jsmith, user_handle: Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false))
    assert_response :unprocessable_content
    assert_nil session[:user_id]
  end

  def test_sign_in_with_a_removed_passkey_says_so
    register_for_jsmith
    passkey = jsmith.passkey_credentials.first
    PasskeyCredential.delete_all
    passkey_sign_in(jsmith, user_handle: passkey.user_handle)
    assert_response :unprocessable_content
    assert_equal passkey.external_id, json['unknown_credential']
  end

  def test_a_challenge_is_used_once
    register_for_jsmith
    post_json '/passkeys/login/options'
    challenge = json['challenge']
    assertion = fake_client.get(challenge: challenge, user_verified: true,
                                user_handle: Base64.urlsafe_decode64(jsmith.passkey_credentials.pick(:user_handle)))
    post_json '/passkeys/login', credential: assertion
    assert_response :success
    reset!
    post_json '/passkeys/login', credential: assertion
    assert_response :unprocessable_content
  end

  def test_an_old_challenge_fails
    register_for_jsmith
    post_json '/passkeys/login/options'
    challenge = json['challenge']
    assertion = fake_client.get(challenge: challenge, user_verified: true,
                                user_handle: Base64.urlsafe_decode64(jsmith.passkey_credentials.pick(:user_handle)))
    travel 6.minutes do
      post_json '/passkeys/login', credential: assertion
    end
    assert_response :unprocessable_content
  end

  def test_garbage_fails_cleanly
    post_json '/passkeys/login/options'
    post_json '/passkeys/login', credential: { id: 'x', type: 'public-key', response: {} }
    assert_response :unprocessable_content
    post_json '/passkeys/login/options'
    post_json '/passkeys/login', credential: 'nonsense'
    assert_response :unprocessable_content
    post_json '/passkeys/login/options'
    post_json '/passkeys/login', credential: { id: 'x', rawId: 'x', type: 'public-key',
                                               response: { clientDataJSON: 'x', authenticatorData: 'x', signature: 'x' } }
    assert_response :unprocessable_content
  end

  def test_works_when_login_is_required
    register_for_jsmith
    with_settings login_required: '1' do
      passkey_sign_in(jsmith)
    end
    assert_response :success
  end

  def test_removing_your_own_passkey
    register_for_jsmith
    log_user('jsmith', 'jsmith')
    passkey = jsmith.passkey_credentials.first
    ActionMailer::Base.deliveries.clear
    delete "/my/passkeys/#{passkey.id}"
    assert_redirected_to '/my/account'
    assert_not PasskeyCredential.exists?(passkey.id)
    assert_equal 1, ActionMailer::Base.deliveries.size
  end

  def test_cannot_remove_someone_elses_passkey
    register_for_jsmith
    log_user('dlopper', 'foo')
    delete "/my/passkeys/#{jsmith.passkey_credentials.first.id}"
    assert_response :not_found
    assert_equal 1, PasskeyCredential.count
  end

  def test_admin_sees_and_removes_a_users_passkey
    register_for_jsmith
    log_user('admin', 'admin')
    get "/users/#{jsmith.id}/edit"
    assert_select 'fieldset.passkeys .passkey-item', text: /Test phone/
    delete "/users/#{jsmith.id}/passkeys/#{jsmith.passkey_credentials.first.id}"
    assert_redirected_to "/users/#{jsmith.id}/edit"
    assert_equal 0, PasskeyCredential.count
  end

  def test_only_admins_remove_other_users_passkeys
    register_for_jsmith
    log_user('dlopper', 'foo')
    delete "/users/#{jsmith.id}/passkeys/#{jsmith.passkey_credentials.first.id}"
    assert_response :forbidden
    assert_equal 1, PasskeyCredential.count
  end

  def test_deleting_the_user_deletes_their_passkeys
    register_for_jsmith
    jsmith.destroy
    assert_equal 0, PasskeyCredential.count
  end
end
