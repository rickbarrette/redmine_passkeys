#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

module RedminePasskeys
  # Keeps a passkey sign-in on this phone or computer after the browser closes. Redmine's session cookie normally
  # lasts only until then, and phones close the browser often. The cookie is given an end date, renewed on each
  # page, while Redmine still ends the session on the server after the admin's Session expiration settings
  # (maximum lifetime and inactivity timeout), as it does for any sign-in.
  module SessionPatch
    KEY = :passkey_keep_session

    def self.included(base)
      base.after_action :keep_passkey_session
    end

    # The cookie can't outlast the session's maximum lifetime. With no lifetime set, Redmine never ends the session
    # by age, and a year is as long as browsers keep a cookie.
    def self.cookie_lifetime
      Setting.session_lifetime? ? Setting.session_lifetime.to_i.minutes : 1.year
    end

    private

    def keep_passkey_session
      return unless session[KEY] && session[:user_id]

      request.session_options[:expire_after] = RedminePasskeys::SessionPatch.cookie_lifetime
    end
  end
end
