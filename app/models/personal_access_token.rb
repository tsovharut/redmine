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

class PersonalAccessToken < ApplicationRecord
  include Redmine::I18n
  include Redmine::SafeAttributes

  PREFIX = 'rmpat_'

  SECRET_BYTES = 20

  LAST_USED_PRECISION = 1.hour

  belongs_to :user

  validates_presence_of :name, :expires_on, :token_digest
  validates_length_of :name, :maximum => 60
  validates_uniqueness_of :name, :scope => :user_id, :case_sensitive => false
  validates_uniqueness_of :token_digest, :case_sensitive => true
  validate :validate_expires_on

  scope :active, lambda {where("#{table_name}.expires_on >= ?", User.current.today)}
  scope :sorted, lambda {order(:created_on => :desc)}

  # The digest is assigned by build_with_secret and must never be mass assigned.
  safe_attributes 'name', 'expires_on'

  def self.build_with_secret(user, attributes=nil)
    secret = "#{PREFIX}#{Redmine::Utils.random_hex(SECRET_BYTES)}"
    token = new(attributes)
    token.user = user
    token.token_digest = digest(secret)
    [token, secret]
  end

  def self.digest(secret)
    Digest::SHA256.hexdigest(secret.to_s)
  end

  def self.find_by_secret(secret)
    secret = secret.to_s
    return nil unless secret.start_with?(PREFIX)

    active.find_by(:token_digest => digest(secret))
  end

  def self.find_active_user(secret)
    token = find_by_secret(secret)
    return nil unless token&.user&.active?

    token.touch_last_used
    token.user
  end

  def self.max_lifetime_days
    Setting.personal_access_token_max_lifetime.to_i
  end

  def expired?
    expires_on.nil? || expires_on < User.current.today
  end

  def touch_last_used
    return if last_used_on && last_used_on > LAST_USED_PRECISION.ago

    update_column(:last_used_on, Time.now)
  end

  private

  def validate_expires_on
    return if expires_on.blank?

    today = User.current.today
    if expires_on < today
      errors.add(:expires_on, :greater_than_or_equal_to, :count => format_date(today))
    elsif (max = self.class.max_lifetime_days) > 0 && expires_on > today + max
      errors.add(:expires_on, :less_than_or_equal_to, :count => format_date(today + max))
    end
  end
end
