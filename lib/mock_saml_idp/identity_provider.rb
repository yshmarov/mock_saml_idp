# frozen_string_literal: true

module MockSamlIdp
  # Mints genuinely signed SAML responses, so tests and manual QA drive the
  # service provider's real validation (signature, digest, audience, conditions,
  # InResponseTo, destination) instead of stubbing the protocol out. Every
  # keyword that shapes the response doubles as a tamper knob, which is how the
  # negative cases get their malformed input.
  class IdentityProvider
    NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
    SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
    AUTHN_CONTEXT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
    PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
    ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
    METADATA_NS = "urn:oasis:names:tc:SAML:2.0:metadata"
    REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    VALIDITY = 5 * 60

    attr_reader :entity_id, :sso_url, :certificate

    def initialize(entity_id:, sso_url:, keypair: nil)
      MockSamlIdp.ensure_allowed_environment!

      @entity_id = entity_id
      @sso_url = sso_url
      @private_key, @certificate = keypair || MockSamlIdp.keypair
    end

    def certificate_pem = certificate.to_pem

    # What a real IdP publishes about itself, for service providers that import
    # metadata rather than take the entity id, URL and certificate separately.
    def metadata
      XMLSecurity::Document.new.tap do |document|
        descriptor = document.add_element("md:EntityDescriptor", "xmlns:md" => METADATA_NS, "entityID" => entity_id)
        idp = descriptor.add_element("md:IDPSSODescriptor", "protocolSupportEnumeration" => PROTOCOL_NS)
        key_info = idp.add_element("md:KeyDescriptor", "use" => "signing")
                      .add_element("ds:KeyInfo", "xmlns:ds" => "http://www.w3.org/2000/09/xmldsig#")
        key_info.add_element("ds:X509Data").add_element("ds:X509Certificate").text = der_base64
        idp.add_element("md:NameIDFormat").text = NAMEID_FORMAT
        idp.add_element("md:SingleSignOnService", "Binding" => REDIRECT_BINDING, "Location" => sso_url)
      end
    end

    # A base64 SAMLResponse, ready to POST to the service provider's ACS.
    #
    # The defaults produce the response a well-behaved IdP would send. The
    # overrides exist so a test can send a badly-behaved one.
    def sign_in(email:, acs_url:, sp_entity_id:, in_response_to:,
                name: nil, audience: sp_entity_id, destination: acs_url,
                recipient: acs_url, issuer: entity_id, assertion_issuer: issuer,
                nameid_format: NAMEID_FORMAT, status: SUCCESS,
                subject_in_response_to: in_response_to,
                not_before: Time.now - VALIDITY, not_on_or_after: Time.now + VALIDITY,
                attributes: {}, sign_assertion: true, sign_response: false, signing_keypair: nil)
      attributes = { "email" => email, "name" => name }.merge((attributes || {}).transform_keys(&:to_s)).compact
      assertion = if status == SUCCESS
                    build_assertion(
                      email:, audience:, recipient:, issuer: assertion_issuer, nameid_format:, attributes:,
                      in_response_to: subject_in_response_to, not_before:, not_on_or_after:
                    )
                  end
      response = build_response(assertion:, issuer:, destination:, in_response_to:, status:)

      # Assertion first: the response's own digest has to cover the signature
      # already sitting inside it.
      sign_in_place(response, assertion.attributes["ID"], signing_keypair) if assertion && sign_assertion
      sign_in_place(response, response.root.attributes["ID"], signing_keypair) if sign_response

      Base64.strict_encode64(response.to_s)
    end

    private

    # Element order is fixed by the SAML schema, which ruby-saml validates the
    # response against: Issuer, Signature, Subject, Conditions, statements.
    def build_assertion(email:, audience:, recipient:, issuer:, nameid_format:, attributes:,
                        in_response_to:, not_before:, not_on_or_after:)
      REXML::Element.new("saml:Assertion").tap do |assertion|
        assertion.add_attributes("xmlns:saml" => ASSERTION_NS, "ID" => identifier, "Version" => "2.0",
                                 "IssueInstant" => timestamp(Time.now))
        assertion.add_element("saml:Issuer").text = issuer
        add_subject(assertion, email:, nameid_format:, recipient:, in_response_to:, not_on_or_after:)
        add_conditions(assertion, audience:, not_before:, not_on_or_after:)
        add_authn_statement(assertion)
        add_attribute_statement(assertion, attributes) unless attributes.empty?
      end
    end

    def add_attribute_statement(assertion, attributes)
      statement = assertion.add_element("saml:AttributeStatement")
      attributes.each { |attribute, value| add_attribute(statement, attribute, value) }
    end

    def add_subject(assertion, email:, nameid_format:, recipient:, in_response_to:, not_on_or_after:)
      subject = assertion.add_element("saml:Subject")
      subject.add_element("saml:NameID", "Format" => nameid_format).text = email
      subject.add_element("saml:SubjectConfirmation", "Method" => BEARER)
             .add_element("saml:SubjectConfirmationData",
                          "NotOnOrAfter" => timestamp(not_on_or_after),
                          "Recipient" => recipient,
                          "InResponseTo" => in_response_to)
    end

    def add_conditions(assertion, audience:, not_before:, not_on_or_after:)
      assertion.add_element("saml:Conditions",
                            "NotBefore" => timestamp(not_before), "NotOnOrAfter" => timestamp(not_on_or_after))
               .add_element("saml:AudienceRestriction")
               .add_element("saml:Audience").text = audience
    end

    def add_authn_statement(assertion)
      assertion.add_element("saml:AuthnStatement", "AuthnInstant" => timestamp(Time.now), "SessionIndex" => identifier)
               .add_element("saml:AuthnContext")
               .add_element("saml:AuthnContextClassRef").text = AUTHN_CONTEXT
    end

    def build_response(assertion:, issuer:, destination:, in_response_to:, status:)
      XMLSecurity::Document.new.tap do |document|
        response = document.add_element("samlp:Response",
                                        "xmlns:samlp" => PROTOCOL_NS, "xmlns:saml" => ASSERTION_NS,
                                        "ID" => identifier, "Version" => "2.0",
                                        "IssueInstant" => timestamp(Time.now),
                                        "Destination" => destination, "InResponseTo" => in_response_to)
        response.add_element("saml:Issuer").text = issuer
        response.add_element("samlp:Status").add_element("samlp:StatusCode", "Value" => status)
        response.add_element(assertion) if assertion
      end
    end

    def add_attribute(statement, name, values)
      attribute = statement.add_element("saml:Attribute",
                                        "Name" => name,
                                        "NameFormat" => "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
      Array(values).each { |value| attribute.add_element("saml:AttributeValue").text = value.to_s }
    end

    # Signs one element of the finished response, in place, the way a real IdP
    # does. Signing the assertion as a standalone document instead would produce
    # a signature that stops verifying the moment it is embedded: exclusive
    # canonicalization treats the PrefixList as inclusive, so the assertion's
    # canonical form picks up the samlp declaration from the response root.
    def sign_in_place(document, element_id, keypair)
      key, certificate = keypair || [@private_key, @certificate]

      element = REXML::XPath.first(document, "//*[@ID=$id]", nil, { "id" => element_id })
      digest = digest_of(document, element_id)
      signature = build_signature(element_id, digest, key, certificate)

      # The schema puts the signature immediately after the issuer.
      element.insert_after(REXML::XPath.first(element, "saml:Issuer", "saml" => ASSERTION_NS), signature)
    end

    # The enveloped-signature digest: the referenced subtree, canonicalized in
    # its document context, before any signature is added to it.
    def digest_of(document, element_id)
      node = XMLSecurity::BaseDocument.safe_load_xml(document.to_s)
                                      .at_xpath("//*[@ID=$id]", nil, { "id" => element_id })
      canonical = node.canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0, inclusive_prefixes)
      Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(canonical))
    end

    def build_signature(reference_id, digest, key, certificate)
      signature = REXML::Element.new("ds:Signature").add_namespace("ds", XMLSecurity::BaseDocument::DSIG)
      signed_info = signature.add_element("ds:SignedInfo")
      signed_info.add_element("ds:CanonicalizationMethod", "Algorithm" => XMLSecurity::BaseDocument::C14N)
      signed_info.add_element("ds:SignatureMethod", "Algorithm" => XMLSecurity::Document::RSA_SHA256)
      add_reference(signed_info, reference_id, digest)

      signature.add_element("ds:SignatureValue").text = signed_info_signature(signature, key)
      signature.add_element("ds:KeyInfo")
               .add_element("ds:X509Data")
               .add_element("ds:X509Certificate").text = der_base64(certificate)
      signature
    end

    def add_reference(signed_info, reference_id, digest)
      reference = signed_info.add_element("ds:Reference", "URI" => "##{reference_id}")
      transforms = reference.add_element("ds:Transforms")
      transforms.add_element("ds:Transform", "Algorithm" => XMLSecurity::Document::ENVELOPED_SIG)
      transforms.add_element("ds:Transform", "Algorithm" => XMLSecurity::BaseDocument::C14N)
                .add_element("ec:InclusiveNamespaces",
                             "xmlns:ec" => XMLSecurity::BaseDocument::C14N,
                             "PrefixList" => XMLSecurity::Document::INC_PREFIX_LIST)
      reference.add_element("ds:DigestMethod", "Algorithm" => XMLSecurity::Document::SHA256)
      reference.add_element("ds:DigestValue").text = digest
    end

    def signed_info_signature(signature, key)
      canonical = XMLSecurity::BaseDocument.safe_load_xml(signature.to_s)
                                           .at_xpath("//ds:SignedInfo", "ds" => XMLSecurity::BaseDocument::DSIG)
                                           .canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0)
      Base64.strict_encode64(key.sign(OpenSSL::Digest.new("SHA256"), canonical))
    end

    def inclusive_prefixes = XMLSecurity::Document::INC_PREFIX_LIST.split

    def der_base64(certificate = self.certificate) = Base64.strict_encode64(certificate.to_der)

    def identifier = "_#{SecureRandom.uuid}"

    def timestamp(time)
      time.to_time.utc.iso8601 if time
    end
  end
end
