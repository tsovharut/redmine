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

class ParameterFilteringTest < ActiveSupport::TestCase
  def test_password_should_be_filtered
    assert_equal '[FILTERED]', filtered('password' => 'secret')['password']
  end

  # An API credential may be supplied as the key request parameter. Without
  # filtering it is written to the log in plaintext, which turns log read access
  # into API access as that user.
  def test_api_key_parameter_should_be_filtered
    assert_equal '[FILTERED]', filtered('key' => 'a' * 40)['key']
  end

  def test_personal_access_token_supplied_as_key_should_be_filtered
    _token, secret =
      PersonalAccessToken.build_with_secret(
        User.find(2), :name => 'Test token', :expires_on => User.current.today + 30
      )
    filtered_params = filtered('key' => secret)
    assert_equal '[FILTERED]', filtered_params['key']
    assert_not_equal secret, filtered_params['key']
  end

  def test_unrelated_parameters_should_not_be_filtered
    assert_equal 'Some issue', filtered('subject' => 'Some issue')['subject']
  end

  private

  def filtered(params)
    ActiveSupport::ParameterFilter
      .new(Rails.application.config.filter_parameters)
      .filter(params)
  end
end
