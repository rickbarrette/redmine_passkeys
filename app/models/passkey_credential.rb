#The MIT License (MIT)
#
#Copyright (c) 2026 rick barrette
#
#Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
#
#The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
#
#THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

# A passkey someone added on My account. Signing in with it is the whole login: the device checks the person's
# fingerprint, face or PIN before it signs, so it counts as two factors.
class PasskeyCredential < ApplicationRecord
  belongs_to :user

  validates :external_id, presence: true, uniqueness: true
  validates :public_key, presence: true
  validates :user_handle, presence: true
  validates :name, presence: true, length: { maximum: 60 }

  scope :sorted, -> { order(:created_at) }

  def self.default_name(user_agent)
    ua = user_agent.to_s
    device = case ua
             when /iPhone/ then 'iPhone'
             when /iPad/ then 'iPad'
             when /Android/ then 'Android'
             when /Macintosh|Mac OS X/ then 'Mac'
             when /Windows/ then 'Windows'
             when /CrOS/ then 'Chromebook'
             when /Linux/ then 'Linux'
             end
    browser = case ua
              when /Edg\// then 'Edge'
              when /Firefox\// then 'Firefox'
              when /Chrome\// then 'Chrome'
              when /Safari\// then 'Safari'
              end
    [device, browser].compact.join(' · ').presence || 'Passkey'
  end
end
