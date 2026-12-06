#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# Each passkey keeps the user ID it was made with. 2026.12.0 derived it from the server's secret_key_base, which a
# rebuilt container can change (when the stack doesn't set SECRET_KEY_BASE), and then every passkey stopped working.
# Passkeys made before this get the value they were made with, worked out while the secret is still the same.
class AddUserHandleToPasskeyCredentials < ActiveRecord::Migration[7.0]
  class Credential < ActiveRecord::Base
    self.table_name = 'passkey_credentials'
  end

  def up
    add_column :passkey_credentials, :user_handle, :string, limit: 64
    Credential.reset_column_information
    Credential.find_each do |c|
      digest = OpenSSL::HMAC.digest('SHA256', Rails.application.secret_key_base, "redmine_passkeys:user:#{c.user_id}")
      c.update_columns(user_handle: Base64.urlsafe_encode64(digest, padding: false))
    end
    change_column_null :passkey_credentials, :user_handle, false
  end

  def down
    remove_column :passkey_credentials, :user_handle
  end
end
