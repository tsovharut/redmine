# frozen_string_literal: true

# Redmine - project management software
# Copyright (C) 2006-  Jean-Philippe Lang
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

require_relative '../test_helper'

class PersonalAccessTokenTest < ActiveSupport::TestCase
  def setup
    User.current = nil
    @user = User.find(2)
  end

  def test_build_with_secret_should_return_a_prefixed_secret
    _token, secret = build_token
    assert secret.start_with?(PersonalAccessToken::PREFIX)
    assert_equal PersonalAccessToken::PREFIX.length + 40, secret.length
  end

  def test_build_with_secret_should_store_only_the_digest
    token, secret = build_token
    token.save!
    assert_equal Digest::SHA256.hexdigest(secret), token.token_digest
    assert_not_equal secret, token.token_digest
    # the plaintext must not be recoverable from the record
    assert_not PersonalAccessToken.column_names.include?('value')
  end

  def test_secrets_should_be_unique
    _t1, s1 = build_token
    _t2, s2 = build_token
    assert_not_equal s1, s2
  end

  def test_should_require_a_name
    token, = build_token(:name => nil)
    assert_not token.valid?
    assert_includes token.errors.attribute_names, :name
  end

  def test_should_require_an_expiration_date
    token, = build_token(:expires_on => nil)
    assert_not token.valid?
    assert_includes token.errors.attribute_names, :expires_on
  end

  def test_name_should_be_unique_per_user
    t1, = build_token(:name => 'CI')
    t1.save!
    t2, = build_token(:name => 'CI')
    assert_not t2.valid?

    other, = build_token(:name => 'CI', :user => User.find(3))
    assert other.valid?, 'same name should be allowed for a different user'
  end

  def test_should_reject_an_expiration_date_in_the_past
    token, = build_token(:expires_on => Date.today - 1)
    assert_not token.valid?
    assert_includes token.errors.attribute_names, :expires_on
  end

  def test_should_reject_an_expiration_date_beyond_the_max_lifetime
    with_settings :personal_access_token_max_lifetime => '30' do
      assert build_token(:expires_on => Date.today + 30).first.valid?
      assert_not build_token(:expires_on => Date.today + 31).first.valid?
    end
  end

  def test_max_lifetime_of_zero_should_mean_no_limit
    with_settings :personal_access_token_max_lifetime => '0' do
      assert build_token(:expires_on => Date.today + 3650).first.valid?
    end
  end

  def test_find_by_secret_should_return_the_token
    token, secret = build_token
    token.save!
    assert_equal token, PersonalAccessToken.find_by_secret(secret)
  end

  def test_find_by_secret_should_reject_a_value_without_the_prefix
    token, secret = build_token
    token.save!
    assert_nil PersonalAccessToken.find_by_secret(secret.sub(PersonalAccessToken::PREFIX, ''))
  end

  def test_find_by_secret_should_ignore_an_expired_token
    token, secret = build_token
    token.save!
    token.update_column(:expires_on, Date.today - 1)
    assert_nil PersonalAccessToken.find_by_secret(secret)
  end

  def test_find_active_user_should_ignore_a_locked_user
    token, secret = build_token
    token.save!
    @user.update_column(:status, User::STATUS_LOCKED)
    assert_nil PersonalAccessToken.find_active_user(secret)
  end

  def test_find_active_user_should_return_the_owner
    token, secret = build_token
    token.save!
    assert_equal @user, PersonalAccessToken.find_active_user(secret)
  end

  def test_expired_should_reflect_the_expiration_date
    token, = build_token
    token.save!
    assert_not token.expired?
    token.update_column(:expires_on, Date.today - 1)
    assert token.reload.expired?
  end

  def test_touch_last_used_should_be_throttled
    token, = build_token
    token.save!

    token.touch_last_used
    first = token.reload.last_used_on
    assert_not_nil first

    # a second use within the throttle window must not write again
    token.touch_last_used
    assert_equal first, token.reload.last_used_on

    token.update_column(:last_used_on, 2.hours.ago)
    token.touch_last_used
    assert token.reload.last_used_on > 1.hour.ago
  end

  def test_destroying_a_user_should_destroy_its_tokens
    token, = build_token
    token.save!
    assert_difference 'PersonalAccessToken.count', -1 do
      @user.destroy
    end
  end

  private

  def build_token(attributes={})
    user = attributes.delete(:user) || @user
    token, secret =
      PersonalAccessToken.build_with_secret(
        user, {:name => 'Test token', :expires_on => Date.today + 30}.merge(attributes)
      )
    [token, secret]
  end
end
