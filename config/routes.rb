#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

RedmineApp::Application.routes.draw do
  # Signing in: a challenge for the browser, then the signed answer
  post 'passkeys/login/options', to: 'passkey_logins#options', as: :passkey_login_options
  post 'passkeys/login', to: 'passkey_logins#create', as: :passkey_login

  # My account: adding (a challenge, then the new passkey) and removing
  post 'my/passkeys/options', to: 'my_passkeys#options', as: :my_passkey_options
  post 'my/passkeys', to: 'my_passkeys#create', as: :my_passkeys
  delete 'my/passkeys/:id', to: 'my_passkeys#destroy', as: :my_passkey

  # Admin: removing someone's passkey
  delete 'users/:user_id/passkeys/:id', to: 'user_passkeys#destroy', as: :user_passkey
end
