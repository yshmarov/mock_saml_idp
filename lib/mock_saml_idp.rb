# frozen_string_literal: true

require "base64"
require "fileutils"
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
  KEYPAIR_MUTEX = Mutex.new

  class << self
    # Where the default keypair is kept between processes. Set it in development
    # so a connection configured against the mock IdP survives a restart.
    attr_reader :keypair_path

    def keypair_path=(path)
      KEYPAIR_MUTEX.synchronize do
        @keypair_path = path
        @keypair = nil
      end
    end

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
      KEYPAIR_MUTEX.synchronize do
        @keypair ||= begin
          path = keypair_path.to_s
          path.empty? ? generate_keypair : load_or_create_keypair(path)
        end
      end
    end

    def reset_keypair!
      KEYPAIR_MUTEX.synchronize { @keypair = nil }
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
      return read_keypair(path) if File.exist?(path)

      FileUtils.mkdir_p(File.dirname(path))
      write_keypair_exclusively(path, generate_keypair)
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

    private

    def read_keypair(path)
      pem = File.read(path)
      [OpenSSL::PKey::RSA.new(pem), OpenSSL::X509::Certificate.new(pem)]
    end

    def write_keypair_exclusively(path, keypair)
      key, certificate = keypair
      temp_path = "#{path}.#{Process.pid}.#{SecureRandom.hex(8)}.tmp"
      File.open(temp_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
        file.write(key.to_pem + certificate.to_pem)
      end
      File.link(temp_path, path)
      keypair
    rescue Errno::EEXIST
      read_keypair(path)
    rescue NotImplementedError, Errno::EPERM, Errno::EOPNOTSUPP
      File.rename(temp_path, path)
      keypair
    ensure
      FileUtils.rm_f(temp_path) if temp_path
    end
  end
end
