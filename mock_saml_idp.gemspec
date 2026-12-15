# frozen_string_literal: true

require_relative "lib/mock_saml_idp/version"

Gem::Specification.new do |spec|
  spec.name = "mock_saml_idp"
  spec.version = MockSamlIdp::VERSION
  spec.authors = ["Yaroslav Shmarov"]
  spec.email = ["yashm@outlook.com"]

  spec.summary = "Test SAML single sign-on with signed responses and test certificates."
  spec.description = <<~DESCRIPTION
    Generate signed SAML 2.0 responses for the same callback your application
    uses for single sign-on. Run service-provider tests for signature,
    audience, destination, expiry, request ID, and certificate rotation.
    Generate IdP metadata and use throwaway keys in Rails or plain Ruby.
    Intended for development and test environments. Extracted from
    EthicsPortal's SAML test suite.
  DESCRIPTION
  spec.homepage = "https://github.com/yshmarov/mock_saml_idp"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "#{spec.homepage}/tree/main"
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"
  spec.metadata["documentation_uri"] = "#{spec.homepage}#readme"
  spec.metadata["bug_tracker_uri"] = "#{spec.homepage}/issues"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir["lib/**/*", "CHANGELOG.md", "MIT-LICENSE", "README.md", "SECURITY.md"]
  spec.require_paths = ["lib"]

  spec.add_dependency "base64"
  # ruby-saml requires logger without declaring it, and Ruby 4 no longer ships it by default.
  spec.add_dependency "logger"
  spec.add_dependency "ruby-saml", "~> 1.18"
end
