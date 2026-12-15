# frozen_string_literal: true

ENV["RAILS_ENV"] = nil
ENV["RACK_ENV"] = "test"
ENV["APP_ENV"] = nil

require "mock_saml_idp"
require "minitest/autorun"

OneLogin::RubySaml::Logging.logger = Logger.new(nil)

module SamlAssertions
  IDP_ENTITY_ID = "https://idp.example.com/entity"
  IDP_SSO_URL = "https://idp.example.com/sso"
  ACS_URL = "https://sp.example.com/auth/saml/callback"
  SP_ENTITY_ID = "https://sp.example.com/auth/saml/metadata"
  REQUEST_ID = "_request-1"

  def idp
    @idp ||= MockSamlIdp::IdentityProvider.new(entity_id: IDP_ENTITY_ID, sso_url: IDP_SSO_URL)
  end

  def settings(certificates: [idp.certificate_pem])
    OneLogin::RubySaml::Settings.new(
      sp_entity_id: SP_ENTITY_ID,
      assertion_consumer_service_url: ACS_URL,
      idp_entity_id: IDP_ENTITY_ID,
      idp_cert_multi: { signing: certificates },
      security: { want_assertions_signed: true, strict_audience_validation: true }
    )
  end

  def saml_response(certificates: [idp.certificate_pem], tamper: nil, **overrides)
    encoded = idp.sign_in(email: "alice@example.com", acs_url: ACS_URL, sp_entity_id: SP_ENTITY_ID,
                          in_response_to: REQUEST_ID, **overrides)
    encoded = Base64.strict_encode64(tamper.call(Base64.decode64(encoded))) if tamper
    OneLogin::RubySaml::Response.new(encoded, settings: settings(certificates:), matches_request_id: REQUEST_ID)
  end

  def assert_rejected(response, reason)
    refute_predicate response, :is_valid?
    assert_match reason, response.errors.join("\n")
  end
end
