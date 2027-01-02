# One-time report tokens

A report must not say which install it came from. App Attest proves that a report comes from a real copy of an
app, but its key ID is the same for the life of the install. The attested key therefore only signs requests for
tokens, and each report spends one token instead.

Issuance is blind. The intake signs a message it cannot read, so it cannot match a spent token to the request that
fetched it, and cannot match two reports to each other.

## Scheme and libraries

Tokens are Privacy Pass tokens of type `0x0002`, blind RSA with a 2048-bit key, as
[RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html#section-6) defines them over
[RFC 9474](https://www.rfc-editor.org/rfc/rfc9474.html) (`RSABSSA-SHA384-PSS-Deterministic`).

| Side      | Implementation                                                                                                                                                                                  |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client    | `_RSA.BlindSigning` in `CryptoExtras` from Apple's [swift-crypto](https://github.com/apple/swift-crypto), 4.3.0 up to 6. Tests pin 4.5.2, which Swift 6.1 can build, and 5.4.0 passes them too. |
| Issuing   | The raw RSA operation of OpenSSL, through `node:crypto` in a Convex Node action                                                                                                                 |
| Accepting | RSA-PSS verification in the Convex runtime's Web Crypto                                                                                                                                         |

The intake tests run the published RFC 9578 vectors, and blind and finalize with Cloudflare's
`@cloudflare/privacypass-ts`.

The client library adds about 2.7 MB to an arm64 iOS app, or 1.2 MB compressed. This is the difference between two
stripped release builds of one small executable with and without tokens. Most of it is swift-crypto's BoringSSL.

## Token

A token is 354 bytes, sent as base64url in `X-Feedback-Token`:

| Bytes | Field                                  |
| ----- | -------------------------------------- |
| 2     | Token type, `0x0002`                   |
| 32    | Random nonce chosen by the client      |
| 32    | SHA-256 of the app's challenge         |
| 32    | SHA-256 of the issuer public key       |
| 256   | Issuer signature over the fields above |

The challenge is an RFC 9577 `TokenChallenge` with issuer name `feedback-intake`, an empty redemption context and
the app slug as origin. It is the same for every install of an app, and a token for one app is refused by another.

## Issuing

`POST /v1/apps/{appId}/tokens`, signed by the attested key exactly as older reports are (`X-Feedback-Key-Id` and
`X-Feedback-Assertion` over the method, path and body hash):

```json
{ "issuerKeyId": "<base64url SHA-256 of the issuer key>", "blindedMessages": ["<base64>"] }
```

The reply is `{"blindSignatures": ["<base64>"]}` in the same order. The client unblinds each signature and checks it
against the issuer key it pins. If any signature fails, it discards the batch and sends nothing.

- A request carries 1 to 10 blinded messages.
- One key gets 20 tokens per 24 hours. Beyond that the reply is HTTP 429.
- An issuer key that the intake does not hold gives HTTP 404.
- `convex run attest:revokeKey '{"appSlug":"…","keyId":"…"}'` revokes an attested key. It then gets HTTP 401.
  The app can still attest a new key, which starts a new limit.

The intake stores only the key's counter and its daily count. It stores neither blinded messages nor signatures.

## Spending

`POST /v1/apps/{appId}/feedback` with `X-Feedback-Token`. The request carries no key ID or assertion, and the intake
refuses one that does. `installId` is not required. The client refuses to send one with a token, and the intake drops
it, whether or not the app sets `anonymousVerifiedReports`.

A report with a token is a verified report. It can be followed and can carry diagnostics and attachments. The
app-wide and service-wide limits still apply, and attachment bytes count against the token (50 MB).

The intake records each spent nonce with the request ID, body hash and report ID it paid for:

- Another report with the same token gets HTTP 401.
- The same report with the same token gets its original report ID, even after the report itself was deleted. Nothing
  is filed again.
- The same request ID with a different body gets HTTP 409.
- A refused report (HTTP 429 or 503) does not spend its token.

These records are kept as long as the issuer key is accepted.

## Client

Pass the pinned issuer key to the attestor and call `refillTokens()` at launch:

```swift
let issuer = try FeedbackTokenIssuer(publicKey: pinnedKey)
let attestor = FeedbackAttestor(client: client, tokenIssuer: issuer)
try? await attestor.refillTokens()
```

- **Batch size:** always 10, so the request does not tell how many reports were sent.
- **Refill rule:** `refillTokens()` fetches a batch when 4 or fewer tokens are left, and otherwise does nothing.
  Sending a report never triggers a refill. Call it at launch or at another moment unrelated to reporting, so that the
  time and address of a fetch do not pair with a report.
- **Empty stock:** a report that finds no token fetches a batch first. This is the one case where a fetch and a report
  come together, and calling `refillTokens()` at launch avoids it.
- **Retries:** the client keeps the token of an unconfirmed report and sends it again with the same body. A token that
  was sent once never goes with another report.
- **No fallback:** with a token issuer set, the client never falls back to the key ID.
- **Storage:** tokens are in the attestor's key store, by default device-only Keychain items. Use a store from one
  process only.

Tokens hide the install from the intake's data. They do not hide the network address of a request.

## Issuer key

Every app has its own issuer key, and every install of an app uses the same one. The app pins the key in its build, so
the intake cannot mark an install by signing its tokens with a different key.

`GET /v1/apps/{appId}/tokens` publishes the keys in use as `{"issuerKeys": ["<base64 DER>"]}`. Anyone can compare them
with the key in the app.

Create a key and save it in the secret store, without printing it:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER 2>/dev/null \
  | openssl pkcs8 -inform DER -topk8 -nocrypt -outform DER | base64 | tr -d '\n' | <save to the secret store>
```

Pipe the saved value into `convex env set FEEDBACK_TOKEN_ISSUER_KEYS_<APP>`, with the slug in upper case and every
other character replaced by `_`. Without the variable, the app's token routes answer HTTP 404 and older clients keep
working. The key must be one line, because whitespace separates keys. Use it for nothing else.

Never share a key between apps. Issuing cannot see which app a blinded message names, so one app's installs could
get tokens for the other. The intake answers token requests with an error while two configured apps load the same key,
which includes two app IDs that differ only in `-` and `_`.

### Rotation

1. Append the new key to the variable, separated by a space. Both keys now issue and are accepted.
2. Ship an app build that pins the new key.
3. Once builds with the old key no longer need to send reports, remove the old key. Its unspent tokens stop working
   at once, and builds that pin it can no longer send reports.
4. Delete the `spentTokens` rows of the old key, and never add that key back: its spent tokens would work again.

If a key leaks, skip the wait in step 3. Whoever holds it can make tokens until it is removed.

## Older clients

Clients without a token issuer send the key ID and an assertion with each report, limited to 10 reports an hour per
key. The intake accepts this **until 1 July 2027**. Ship a build with tokens before then. A later release removes the
old path.
