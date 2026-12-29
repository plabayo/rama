# Certificate requests and message authentication

The RFC text files are reference copies from the [RFC Editor](https://www.rfc-editor.org/).
They are excluded from the published crate.

## Enrollment profile

[RFC 2986 §4](rfc2986.txt) defines the signed request. The Boring adapter
accepts one v1 request, an uncompressed named P-256 SPKI
([RFC 5480](rfc5480.txt), [RFC 8813](rfc8813.txt)) and ECDSA with SHA-256
with absent parameters ([RFC 5758](rfc5758.txt)). The issuer provides all
certificate fields except the public key. A valid signature proves possession
at signing time. Check the expected key, identity, authorization and a fresh
channel challenge before issuance. Bound the input before parsing it.

[rcgen](https://docs.rs/rcgen/latest/rcgen/struct.CertificateSigningRequestParams.html)
also verifies requests before use. This narrower profile rejects all attributes.
That avoids extension copying, including CA privileges as discussed in the
[OpenSSL CA warnings](https://docs.openssl.org/3.5/man1/openssl-ca/), and
ambiguous [duplicate extensions](https://github.com/golang/go/issues/50988).
Always propagate verification errors. The [OpenSSL return-value advisory](https://openssl-library.org/news/secadv/20211214.txt)
illustrates this failure mode in another implementation.

The two public fixtures were created with OpenSSL 3.6.2. Run the command
again with `-addext basicConstraints=CA:true` for the extension fixture.
The private keys were discarded.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -keyout /dev/null -subj /CN=fixture -outform DER -out openssl-p256.der
openssl req -inform DER -in openssl-p256.der -noout -verify
```

## Wire formats

[RFC 7518 §3.4](rfc7518.txt) uses two 32-byte big-endian integers for
ES256. Preserve leading zeros. The CSR itself uses DER signatures.
[RFC 5915](rfc5915.txt) and [RFC 7468](rfc7468.txt) describe key and
text encodings. Key material stays with the provider.

[RFC 2104](rfc2104.txt) defines HMAC key normalization, including keys
larger than a hash block. Exercise provider implementations with
[RFC 4231](rfc4231.txt) vectors. The streaming digest uses RustCrypto
for SHA-256 ([RFC 6234](rfc6234.txt)).
