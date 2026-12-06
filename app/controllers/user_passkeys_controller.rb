#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# An admin removing someone's passkey, e.g. for a lost phone. The person gets the same email as when they remove one.
class UserPasskeysController < ApplicationController
  self.main_menu = false

  before_action :require_admin

  def destroy
    user = User.find_by(id: params[:user_id])
    passkey = user&.passkey_credentials&.find_by(id: params[:id])
    return render_404 unless passkey

    passkey.destroy
    Mailer.deliver_security_notification(
      user, User.current,
      title: :label_my_account, message: :mail_body_security_notification_remove,
      field: :label_passkey, value: passkey.name, url: { controller: 'my', action: 'account' }
    )
    flash[:notice] = l(:notice_passkey_removed, name: passkey.name)
    redirect_to edit_user_path(user)
  end
end
