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

class PersonalAccessTokensController < ApplicationController
  self.main_menu = false

  # Default expiration offered by the form, unless the administrator caps the
  # lifetime below it.
  DEFAULT_EXPIRATION_DAYS = 90

  before_action :require_login, :require_rest_api_enabled
  before_action :find_token, :only => :destroy

  require_sudo_mode :create, :destroy

  def index
    load_tokens
    @token = new_token
  end

  def create
    @token, secret = PersonalAccessToken.build_with_secret(User.current)
    @token.safe_attributes = params[:personal_access_token]

    if @token.save
      # The plaintext is deliberately not carried through the session: it is
      # rendered once, here, and never persisted anywhere.
      @secret = secret
      @token = new_token
      flash.now[:notice] = l(:notice_personal_access_token_created)
      no_store
    end
    load_tokens
    render :action => 'index'
  end

  def destroy
    @token.destroy
    flash[:notice] = l(:notice_personal_access_token_revoked)
    redirect_to my_personal_access_tokens_path
  end

  private

  # my/sidebar is rendered alongside this page and expects @user
  def load_tokens
    @user = User.current
    @tokens = @user.personal_access_tokens.sorted.to_a
  end

  def new_token
    PersonalAccessToken.new(:expires_on => default_expiration_date)
  end

  def find_token
    @token = User.current.personal_access_tokens.find(params[:id])
  rescue ActiveRecord::RecordNotFound
    render_404
  end

  # Personal access tokens only authenticate the REST API, so the whole
  # section is hidden when the API is turned off.
  def require_rest_api_enabled
    render_404 unless Setting.rest_api_enabled?
  end

  def default_expiration_date
    max = PersonalAccessToken.max_lifetime_days
    days = max > 0 ? [max, DEFAULT_EXPIRATION_DAYS].min : DEFAULT_EXPIRATION_DAYS
    User.current.today + days
  end
end
