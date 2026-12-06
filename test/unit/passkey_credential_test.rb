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

class PasskeyCredentialTest < ActiveSupport::TestCase
  def test_default_names
    assert_equal 'iPhone · Safari',
                 PasskeyCredential.default_name('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile/15E148 Safari/604.1')
    assert_equal 'Windows · Edge', PasskeyCredential.default_name('Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36 Edg/130.0')
    assert_equal 'Passkey', PasskeyCredential.default_name(nil)
  end

  def test_user_handle_is_random_until_the_account_has_a_passkey
    user = User.find(2)
    PasskeyCredential.where(user: user).delete_all
    handle = RedminePasskeys.user_handle(user)
    assert_equal 32, Base64.urlsafe_decode64(handle).bytesize
    assert_not_equal handle, RedminePasskeys.user_handle(user)

    user.passkey_credentials.create!(external_id: 'abc', public_key: 'key', name: 'x', user_handle: handle)
    assert_equal handle, RedminePasskeys.user_handle(user)
  end
end
