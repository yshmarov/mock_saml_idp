# frozen_string_literal: true

require "test_helper"
require "tmpdir"

class MockSamlIdpTest < Minitest::Test
  def test_refuses_to_run_outside_development_and_test
    with_env("RAILS_ENV" => nil, "RACK_ENV" => "staging", "APP_ENV" => nil) do
      assert_raises(MockSamlIdp::ProductionUseError) do
        MockSamlIdp::IdentityProvider.new(entity_id: "idp", sso_url: "https://idp.example.com/sso")
      end
    end
  end

  def test_empty_environment_variables_fall_through
    with_env("RAILS_ENV" => "", "RACK_ENV" => "test", "APP_ENV" => "") do
      assert_equal "test", MockSamlIdp.environment
    end
  end

  def test_does_not_create_keypair_outside_allowed_environments
    Dir.mktmpdir do |dir|
      path = File.join(dir, "idp.pem")
      with_keypair_path(path) do
        with_env("RACK_ENV" => "staging") do
          assert_raises(MockSamlIdp::ProductionUseError) do
            MockSamlIdp::IdentityProvider.new(entity_id: "idp", sso_url: "https://idp.example.com/sso")
          end
        end
        refute_path_exists path
      end
    end
  end

  def test_parses_a_redirect_binding_authn_request
    settings = OneLogin::RubySaml::Settings.new(
      sp_entity_id: SamlAssertions::SP_ENTITY_ID,
      assertion_consumer_service_url: SamlAssertions::ACS_URL,
      idp_sso_service_url: SamlAssertions::IDP_SSO_URL
    )
    request = OneLogin::RubySaml::Authrequest.new
    encoded = URI.decode_www_form(URI(request.create(settings)).query).to_h.fetch("SAMLRequest")

    parsed = MockSamlIdp.parse_authn_request(encoded)

    assert_equal request.uuid, parsed[:id]
    assert_equal SamlAssertions::ACS_URL, parsed[:acs_url]
    assert_equal SamlAssertions::SP_ENTITY_ID, parsed[:issuer]
  end

  def test_an_unreadable_authn_request_parses_to_nothing
    assert_empty MockSamlIdp.parse_authn_request("not saml")
  end

  def test_a_non_authn_request_xml_document_parses_to_nothing
    logout_xml = <<~XML
      <samlp:LogoutRequest xmlns:samlp="#{MockSamlIdp::IdentityProvider::PROTOCOL_NS}"
                           xmlns:saml="#{MockSamlIdp::IdentityProvider::ASSERTION_NS}"
                           ID="_logout-1">
        <saml:Issuer>#{SamlAssertions::SP_ENTITY_ID}</saml:Issuer>
      </samlp:LogoutRequest>
    XML

    assert_empty MockSamlIdp.parse_authn_request("<html/>")
    assert_empty MockSamlIdp.parse_authn_request(Base64.strict_encode64(logout_xml))
  end

  def test_parses_a_post_binding_authn_request_and_strips_issuer_whitespace
    xml = <<~XML
      <samlp:AuthnRequest xmlns:samlp="#{MockSamlIdp::IdentityProvider::PROTOCOL_NS}"
                          xmlns:saml="#{MockSamlIdp::IdentityProvider::ASSERTION_NS}"
                          ID="_post-1"
                          AssertionConsumerServiceURL="#{SamlAssertions::ACS_URL}">
        <saml:Issuer>
          #{SamlAssertions::SP_ENTITY_ID}
        </saml:Issuer>
      </samlp:AuthnRequest>
    XML
    parsed = MockSamlIdp.parse_authn_request(Base64.strict_encode64(xml))

    assert_equal "_post-1", parsed[:id]
    assert_equal SamlAssertions::ACS_URL, parsed[:acs_url]
    assert_equal SamlAssertions::SP_ENTITY_ID, parsed[:issuer]
  end

  def test_a_persisted_keypair_survives_a_restart
    Dir.mktmpdir do |dir|
      path = File.join(dir, "idp.pem")
      first = MockSamlIdp.load_or_create_keypair(path)
      second = MockSamlIdp.load_or_create_keypair(path)

      assert_equal first.last.to_pem, second.last.to_pem
      assert_equal 0o600, File.stat(path).mode & 0o777
    end
  end

  def test_load_or_create_keypair_creates_missing_parent_directories
    Dir.mktmpdir do |dir|
      path = File.join(dir, "nested", "dir", "idp.pem")
      keypair = MockSamlIdp.load_or_create_keypair(path)

      assert_path_exists path
      assert_equal 0o600, File.stat(path).mode & 0o777
      assert_equal keypair.last.to_pem, MockSamlIdp.load_or_create_keypair(path).last.to_pem
    end
  end

  def test_setting_keypair_path_invalidates_cached_keypair
    Dir.mktmpdir do |dir|
      path = File.join(dir, "idp.pem")
      previous = MockSamlIdp.keypair_path
      throwaway = MockSamlIdp.keypair
      MockSamlIdp.keypair_path = path

      refute_equal throwaway.last.to_pem, MockSamlIdp.keypair.last.to_pem
      assert_path_exists path

      MockSamlIdp.keypair_path = ""

      assert_instance_of OpenSSL::X509::Certificate, MockSamlIdp.keypair.last
    ensure
      MockSamlIdp.keypair_path = previous
    end
  end

  def test_concurrent_load_or_create_keypair_returns_the_same_keypair
    Dir.mktmpdir do |dir|
      path = File.join(dir, "idp.pem")
      certs = Array.new(4) { Thread.new { MockSamlIdp.load_or_create_keypair(path).last.to_pem } }.map(&:value)

      assert_equal 1, certs.uniq.size
      assert_equal 0o600, File.stat(path).mode & 0o777
    end
  end

  def test_generated_certificates_have_distinct_positive_serials
    first = MockSamlIdp.generate_keypair.last
    second = MockSamlIdp.generate_keypair.last

    assert_operator first.serial, :>, 0
    assert_operator second.serial, :>, 0
    refute_equal first.serial, second.serial
  end

  private

  def with_keypair_path(path)
    previous = MockSamlIdp.keypair_path
    MockSamlIdp.keypair_path = path
    MockSamlIdp.reset_keypair!
    yield
  ensure
    MockSamlIdp.keypair_path = previous
    MockSamlIdp.reset_keypair!
  end

  def with_env(overrides)
    previous = overrides.keys.to_h { |key| [key, ENV.fetch(key, nil)] }
    overrides.each { |key, value| ENV[key] = value }
    yield
  ensure
    previous.each { |key, value| ENV[key] = value }
  end
end
