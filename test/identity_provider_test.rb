# frozen_string_literal: true

require "date"
require "test_helper"

# Each case runs ruby-saml's real validation, the way a service provider would.
class IdentityProviderTest < Minitest::Test
  include SamlAssertions

  def test_a_well_behaved_response_validates
    response = saml_response(name: "Alice")

    assert_predicate response, :is_valid?, response.errors.join(", ")
    assert_equal "alice@example.com", response.nameid
    assert_equal "Alice", response.attributes["name"]
  end

  def test_extra_attributes_are_asserted
    response = saml_response(attributes: { groups: %w[admins staff] })

    assert_predicate response, :is_valid?, response.errors.join(", ")
    assert_equal %w[admins staff], response.attributes.multi("groups")
  end

  def test_an_assertion_without_attributes_validates
    response = saml_response(attributes: { email: nil })

    assert_predicate response, :is_valid?, response.errors.join(", ")
    assert_nil response.attributes["email"]
  end

  def test_nil_attributes_is_accepted
    response = saml_response(attributes: nil)

    assert_predicate response, :is_valid?, response.errors.join(", ")
    assert_equal "alice@example.com", response.attributes["email"]
  end

  def test_signing_the_envelope_as_well_still_validates
    assert_predicate saml_response(sign_response: true), :is_valid?
  end

  def test_rewriting_the_identity_after_signing_breaks_the_digest
    response = saml_response(tamper: ->(xml) { xml.gsub("alice@example.com", "mallory@example.com") })

    assert_rejected response, /Invalid Signature/
  end

  def test_either_certificate_validates_during_a_rotation
    rotated = MockSamlIdp.generate_keypair
    certificates = [idp.certificate_pem, rotated.last.to_pem]

    assert_predicate saml_response(certificates:, signing_keypair: rotated), :is_valid?
    assert_predicate saml_response(certificates:), :is_valid?
  end

  def test_an_untrusted_key_is_refused
    assert_rejected saml_response(signing_keypair: MockSamlIdp.generate_keypair), /Invalid Signature/
  end

  def test_an_envelope_only_signature_is_refused_when_assertions_must_be_signed
    assert_rejected saml_response(sign_assertion: false, sign_response: true), /Assertion of the Response is not signed/
  end

  def test_an_unsigned_assertion_is_refused
    assert_rejected saml_response(sign_assertion: false), /Signature Element/
  end

  def test_a_different_audience_is_refused
    assert_rejected saml_response(audience: "https://someone-else.example/metadata"), /Invalid Audience/
  end

  def test_an_expired_assertion_is_refused
    assert_rejected saml_response(not_before: Time.now - 1200, not_on_or_after: Time.now - 600), /NotOnOrAfter/
  end

  def test_an_assertion_not_yet_valid_is_refused
    assert_rejected saml_response(not_before: Time.now + 600, not_on_or_after: Time.now + 1200), /NotBefore/
  end

  def test_omitting_validity_timestamps_produces_a_valid_response
    response = saml_response(not_before: nil, not_on_or_after: nil)

    assert_predicate response, :is_valid?, response.errors.join(", ")
    assert_nil response.not_before
    assert_nil response.not_on_or_after
  end

  def test_datetime_validity_timestamps_validate
    response = saml_response(not_before: DateTime.now - 1, not_on_or_after: DateTime.now + 1)

    assert_predicate response, :is_valid?, response.errors.join(", ")
  end

  def test_an_answer_to_another_request_is_refused
    assert_rejected saml_response(in_response_to: "_someone-elses-request"), /InResponseTo/
  end

  def test_another_destination_is_refused
    assert_rejected saml_response(destination: "https://elsewhere.example/acs"), /received at/
  end

  def test_another_issuer_is_refused
    response = saml_response(issuer: "https://impostor.example")

    assert_rejected response, /issuer/
    assert_equal ["https://impostor.example"], response.issuers
  end

  def test_assertion_issuer_can_be_overridden_independently
    response = saml_response(assertion_issuer: "https://impostor.example")

    assert_rejected response, /issuer/
    assert_equal [SamlAssertions::IDP_ENTITY_ID, "https://impostor.example"], response.issuers
  end

  def test_a_non_success_status_is_refused
    response = saml_response(status: "urn:oasis:names:tc:SAML:2.0:status:Requester")

    assert_rejected response, /not Success/
    assert_nil response.nameid
  end

  def test_a_signed_non_success_response_omits_the_assertion
    response = saml_response(status: "urn:oasis:names:tc:SAML:2.0:status:Requester", sign_response: true)

    assert_rejected response, /not Success/
    assert_nil response.nameid
  end

  def test_metadata_carries_the_signing_certificate_and_sso_url
    metadata = OneLogin::RubySaml::IdpMetadataParser.new.parse_to_hash(idp.metadata.to_s)

    assert_equal IDP_ENTITY_ID, metadata[:idp_entity_id]
    assert_equal IDP_SSO_URL, metadata[:idp_sso_service_url]
    assert_equal Base64.strict_encode64(idp.certificate.to_der), metadata[:idp_cert]
  end
end
