# frozen_string_literal: true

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

  def test_an_answer_to_another_request_is_refused
    assert_rejected saml_response(in_response_to: "_someone-elses-request"), /InResponseTo/
  end

  def test_another_destination_is_refused
    assert_rejected saml_response(destination: "https://elsewhere.example/acs"), /received at/
  end

  def test_another_issuer_is_refused
    assert_rejected saml_response(issuer: "https://impostor.example", assertion_issuer: "https://impostor.example"),
                    /issuer/
  end

  def test_a_non_success_status_is_refused
    assert_rejected saml_response(status: "urn:oasis:names:tc:SAML:2.0:status:Requester"), /not Success/
  end

  def test_metadata_carries_the_signing_certificate_and_sso_url
    metadata = OneLogin::RubySaml::IdpMetadataParser.new.parse_to_hash(idp.metadata.to_s)

    assert_equal IDP_ENTITY_ID, metadata[:idp_entity_id]
    assert_equal IDP_SSO_URL, metadata[:idp_sso_service_url]
    assert_equal Base64.strict_encode64(idp.certificate.to_der), metadata[:idp_cert]
  end

  def test_sign_in_uses_a_consistent_timestamp_across_the_response
    provider = idp
    tick = Time.utc(2026, 1, 1, 12, 0, 0)
    encoded = Time.stub(:now, -> { tick.tap { tick += 1 } }) do
      provider.sign_in(email: "alice@example.com", acs_url: ACS_URL, sp_entity_id: SP_ENTITY_ID,
                       in_response_to: REQUEST_ID)
    end
    doc = REXML::Document.new(Base64.decode64(encoded))
    ns = { "p" => MockSamlIdp::IdentityProvider::PROTOCOL_NS, "a" => MockSamlIdp::IdentityProvider::ASSERTION_NS }
    instants = [doc.root.attributes["IssueInstant"],
                REXML::XPath.first(doc, "//a:Assertion", ns).attributes["IssueInstant"],
                REXML::XPath.first(doc, "//a:AuthnStatement", ns).attributes["AuthnInstant"]]
    conditions = REXML::XPath.first(doc, "//a:Conditions", ns).attributes

    assert_equal ["2026-01-01T12:00:00Z"] * 3, instants
    assert_equal ["2026-01-01T11:55:00Z", "2026-01-01T12:05:00Z"], [conditions["NotBefore"], conditions["NotOnOrAfter"]]
  end
end
