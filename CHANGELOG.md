# Changelog

## [1.1.0](https://rubygems.org/gems/mock_saml_idp/versions/1.1.0)

Thanks to [wtn](https://github.com/wtn) for every change in this release.

- Parallel processes that share a new `keypair_path` now end up with the same
  key. Before, each process could keep its own. Missing folders in the path are
  created, and setting a new path drops the key already in memory.
- Generated certificates get a random serial number. It was always 1.
- `not_before` and `not_on_or_after` accept `nil`, which leaves the attribute
  out, and any object with `to_time`, such as `DateTime`.
- `assertion_issuer` follows `issuer` when you set only `issuer`.
- `parse_authn_request` returns `{}` for XML that is not an `AuthnRequest`, and
  strips whitespace from the issuer.
- A response with a status other than success no longer contains an assertion.
- An assertion without attributes no longer has an empty `AttributeStatement`.
- Empty `RAILS_ENV`, `RACK_ENV` and `APP_ENV` values are ignored, and the
  environment is checked before a key is generated.
- Requires ruby-saml 1.18 or later.

## [1.0.0](https://rubygems.org/gems/mock_saml_idp/versions/1.0.0)

- First stable release, with the same API as 0.1.0. From now on, a breaking
  change comes only in a major version.
- Document callback integration, test cases, local key handling, and private vulnerability reporting.

## [0.1.0](https://rubygems.org/gems/mock_saml_idp/versions/0.1.0)

- First release, extracted from EthicsPortal: `MockSamlIdp::IdentityProvider`
  signs SAML responses and publishes IdP metadata, `MockSamlIdp.parse_authn_request`
  reads a service provider's AuthnRequest, and `MockSamlIdp.keypair_path` keeps
  the signing key between restarts in development.
