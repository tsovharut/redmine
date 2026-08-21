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

require_relative '../../test_helper'

class Redmine::ApiTest::PersonalAccessTokenTest < Redmine::ApiTest::Base
  def teardown
    User.current = nil
  end

  def test_api_should_accept_personal_access_token_in_header
    user, secret = generate_token
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  def test_api_should_accept_personal_access_token_as_parameter
    user, secret = generate_token
    get "/users/current.xml?key=#{secret}"
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  def test_api_should_accept_personal_access_token_as_http_basic_username
    user, secret = generate_token
    get '/users/current.xml', :headers => credentials(secret, 'X')
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  def test_api_should_deny_expired_personal_access_token
    _user, secret = generate_token
    PersonalAccessToken.last.update_column(:expires_on, Date.today - 1)
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :unauthorized
  end

  def test_api_should_deny_personal_access_token_of_a_locked_user
    user, secret = generate_token
    user.update_column(:status, User::STATUS_LOCKED)
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :unauthorized
  end

  def test_api_should_deny_unknown_personal_access_token
    generate_token
    get '/users/current.xml',
        :headers => {'X-Redmine-API-Key' => "#{PersonalAccessToken::PREFIX}0000000000"}
    assert_response :unauthorized
  end

  def test_api_should_deny_revoked_personal_access_token
    _user, secret = generate_token
    PersonalAccessToken.last.destroy
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :unauthorized
  end

  def test_api_should_accept_personal_access_token_when_twofa_is_active
    user, secret = generate_token
    user.update(:twofa_scheme => 'totp')
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :ok
  end

  def test_using_a_personal_access_token_should_update_last_used_on
    _user, secret = generate_token
    token = PersonalAccessToken.last
    assert_nil token.last_used_on

    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => secret}
    assert_response :ok
    assert_not_nil token.reload.last_used_on
  end

  def test_api_should_still_accept_legacy_api_key_in_header
    user = User.generate!
    token = Token.create!(:user => user, :action => 'api')
    get '/users/current.xml', :headers => {'X-Redmine-API-Key' => token.value}
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  def test_api_should_still_accept_legacy_api_key_as_parameter
    user = User.generate!
    token = Token.create!(:user => user, :action => 'api')
    get "/users/current.xml?key=#{token.value}"
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  def test_api_should_still_accept_legacy_api_key_as_http_basic_username
    user = User.generate!
    token = Token.create!(:user => user, :action => 'api')
    get '/users/current.xml', :headers => credentials(token.value, 'X')
    assert_response :ok
    assert_select 'user > id', :text => user.id.to_s
  end

  private

  def generate_token(user=nil)
    user ||= User.generate!
    token, secret =
      PersonalAccessToken.build_with_secret(
        user, :name => 'Test token', :expires_on => Date.today + 30
      )
    token.save!
    [user, secret]
  end
end
