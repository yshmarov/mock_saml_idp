# frozen_string_literal: true

require "base64"
require "openssl"
require "securerandom"
require "time"
require "onelogin/ruby-saml"

require_relative "mock_saml_idp/version"
require_relative "mock_saml_idp/identity_provider"

# A SAML 2.0 identity provider for development and tests. It signs assertions
# with a real key, so the service provider's real validation runs against them.
module MockSamlIdp
  class ProductionUseError < StandardError; end

  # An allowlist rather than a production check: a staging server is just as
  # wrong a place to mint assertions.
  ALLOWED_ENVIRONMENTS = %w[development test].freeze

  class << self
    # Where the default keypair is kept between processes. Set it in development
    # so a connection configured against the mock IdP survives a restart.
    attr_accessor :keypair_path

    def environment
      if defined?(Rails) && Rails.respond_to?(:env)
        rails_env = Rails.env.to_s
        return rails_env unless rails_env.empty?
      end

      ENV.values_at("RAILS_ENV", "RACK_ENV", "APP_ENV").find { |value| value && !value.empty? } || "development"
    end

    def ensure_allowed_environment!
      return if ALLOWED_ENVIRONMENTS.include?(environment)

      raise ProductionUseError, "MockSamlIdp is a development and test tool (environment: #{environment})"
    end

    # One keypair per process unless keypair_path is set.
    def keypair
      @keypair ||= keypair_path ? load_or_create_keypair(keypair_path) : generate_keypair
    end

    def reset_keypair!
      @keypair = nil
    end

    def generate_keypair
      key = OpenSSL::PKey::RSA.new(2048)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = OpenSSL::BN.rand(63)
      certificate.subject = certificate.issuer = OpenSSL::X509::Name.new([["CN", "Mock SAML IdP"]])
      certificate.public_key = key.public_key
      certificate.not_before = Time.now - 3600
      certificate.not_after = Time.now + (10 * 365 * 24 * 3600)
      certificate.sign(key, OpenSSL::Digest.new("SHA256"))
      [key, certificate]
    end

    def load_or_create_keypair(path)
      path = path.to_s
      if File.exist?(path)
        pem = File.read(path)
        [OpenSSL::PKey::RSA.new(pem), OpenSSL::X509::Certificate.new(pem)]
      else
        generate_keypair.tap do |key, certificate|
          File.write(path, key.to_pem + certificate.to_pem)
          File.chmod(0o600, path)
        end
      end
    end

    # The AuthnRequest a service provider sent, as far as a mock IdP cares:
    # which request the response must answer and where to send it. Accepts both
    # the deflated redirect-binding encoding and the plain POST-binding one.
    def parse_authn_request(encoded)
      xml = OneLogin::RubySaml::SamlMessage.new.send(:decode_raw_saml, encoded, OneLogin::RubySaml::Settings.new)
      root = REXML::Document.new(xml).root
      return {} unless root&.name == "AuthnRequest" && root.namespace == IdentityProvider::PROTOCOL_NS

      {
        id: root.attributes["ID"],
        acs_url: root.attributes["AssertionConsumerServiceURL"],
        issuer: REXML::XPath.first(root, "saml:Issuer", "saml" => IdentityProvider::ASSERTION_NS)&.text&.strip
      }
    rescue StandardError
      {}
    end
  end
end
