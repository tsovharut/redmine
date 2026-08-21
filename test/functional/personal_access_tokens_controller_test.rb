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

class PersonalAccessTokensControllerTest < Redmine::ControllerTest
  def setup
    User.current = nil
    Setting.rest_api_enabled = '1'
  end

  def teardown
    Setting.rest_api_enabled = '0'
    User.current = nil
  end

  def test_index_should_require_login
    get :index
    assert_response :found
    assert_redirected_to(/\/login/)
  end

  def test_index_should_404_when_the_rest_api_is_disabled
    Setting.rest_api_enabled = '0'
    @request.session[:user_id] = 2
    get :index
    assert_response :not_found
  end

  def test_index_should_list_only_the_current_users_tokens
    mine = create_token(User.find(2), :name => 'Mine')
    theirs = create_token(User.find(3), :name => 'Theirs')

    @request.session[:user_id] = 2
    get :index
    assert_response :success
    assert_select 'table.personal_access_tokens td.name', :text => mine.name
    assert_select 'table.personal_access_tokens td.name', :text => theirs.name, :count => 0
  end

  def test_index_should_show_the_creation_form
    @request.session[:user_id] = 2
    get :index
    assert_response :success
    assert_select 'form[action=?]', '/my/personal_access_tokens' do
      assert_select 'input[name=?]', 'personal_access_token[name]'
      assert_select 'input[name=?]', 'personal_access_token[expires_on]'
    end
  end

  def test_create_should_create_a_token_and_show_the_secret_once
    @request.session[:user_id] = 2
    assert_difference 'PersonalAccessToken.count' do
      post(
        :create,
        :params => {
          :personal_access_token => {
            :name => 'CI', :expires_on => (User.current.today + 30).to_s
          }
        }
      )
    end
    assert_response :success

    token = PersonalAccessToken.order(:id => :desc).first
    assert_equal 'CI', token.name
    assert_equal 2, token.user_id

    secret = css_select('pre#personal-access-token-secret').first.text.strip
    assert secret.start_with?(PersonalAccessToken::PREFIX)
    # the value shown is the one that authenticates, and only its digest is stored
    assert_equal token, PersonalAccessToken.find_by_secret(secret)
    assert_equal Digest::SHA256.hexdigest(secret), token.token_digest
  end

  def test_create_should_not_persist_the_secret_anywhere
    @request.session[:user_id] = 2
    post(
      :create,
      :params => {
        :personal_access_token => {
          :name => 'CI', :expires_on => (User.current.today + 30).to_s
        }
      }
    )
    secret = css_select('pre#personal-access-token-secret').first.text.strip
    # not in the session, and not readable back from the record
    assert_not session.to_hash.inspect.include?(secret)
    assert_not PersonalAccessToken.order(:id => :desc).first.attributes.value?(secret)
  end

  def test_create_with_a_blank_name_should_fail
    @request.session[:user_id] = 2
    assert_no_difference 'PersonalAccessToken.count' do
      post(
        :create,
        :params => {
          :personal_access_token => {
            :name => '', :expires_on => (User.current.today + 30).to_s
          }
        }
      )
    end
    assert_response :success
    assert_select '#errorExplanation'
    assert_select 'pre#personal-access-token-secret', :count => 0
  end

  def test_create_beyond_the_max_lifetime_should_fail
    @request.session[:user_id] = 2
    with_settings :personal_access_token_max_lifetime => '30' do
      assert_no_difference 'PersonalAccessToken.count' do
        post(
          :create,
          :params => {
            :personal_access_token => {
              :name => 'Too long', :expires_on => (User.current.today + 31).to_s
            }
          }
        )
      end
    end
    assert_response :success
    assert_select '#errorExplanation'
  end

  def test_create_should_not_allow_mass_assigning_the_digest
    @request.session[:user_id] = 2
    post(
      :create,
      :params => {
        :personal_access_token => {
          :name => 'CI',
          :expires_on => (User.current.today + 30).to_s,
          :token_digest => 'a' * 64
        }
      }
    )
    assert_response :success
    assert_not_equal 'a' * 64, PersonalAccessToken.order(:id => :desc).first.token_digest
  end

  def test_destroy_should_revoke_the_token
    token = create_token(User.find(2))
    @request.session[:user_id] = 2
    assert_difference 'PersonalAccessToken.count', -1 do
      delete :destroy, :params => {:id => token.id}
    end
    assert_redirected_to '/my/personal_access_tokens'
  end

  def test_destroy_should_not_touch_another_users_token
    token = create_token(User.find(3))
    @request.session[:user_id] = 2
    assert_no_difference 'PersonalAccessToken.count' do
      delete :destroy, :params => {:id => token.id}
    end
    assert_response :not_found
  end

  private

  def create_token(user, attributes={})
    token, _secret =
      PersonalAccessToken.build_with_secret(
        user,
        {:name => 'Test token', :expires_on => Date.today + 30}.merge(attributes)
      )
    token.save!
    token
  end
end
