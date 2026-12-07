# Institutional participant portal — deployment

This is a real read-only participant product, not the test harness. It uses the existing ipn-proof Java module and native client, without any database login or money processing logic. Two separately isolated presentation roles are required: the HTTPS staff portal (never holds IPN signing keys) and the HTTPS read connector (one institution, hardware signer, never accepts browser traffic). No Spring or new financial service.

Build with the existing `mvn -B clean package`. Deploy only the four frontend assets from portals/ (index.html, portal.css, portal.js, portal-model.mjs); never deploy tests. Use independent OS identities, private network firewall rules, institution-issued TLS certificates, trusted CA stores, and an HSM vendor JCA provider already registered on the connector JVM. Start each role with IPN_ENV=production and the configured IPN_NETWORK_ID, without database credentials:

```sh
java -cp 'ipn-app/target/lib/*' com.elepay.ipn.proof.PortalService connector /secure/connector.properties
java -cp 'ipn-app/target/lib/*' com.elepay.ipn.proof.PortalService portal /secure/portal.properties
```

All properties are required (no default deployment address, port, credentials, pool, deadline or institution ID). Config and secret files must be owner-only. Common: bind.address, bind.port, workers, queue, request.deadline.seconds, response.deadline.seconds, request.max.headers, max.connections. Each TLS prefix below requires .keystore, .key.password.file, .truststore, .trust.password.file, all PKCS12 stores; private key store and password files are owner-only. Configure explicit HTTPS origins without a trailing slash, omitting port 443. Staff/server TLS trust is the staff certificate CA, not the bank's participant certificate CA. Connector server trust is the private portal client CA, with an additional exact peer certificate fingerprint pin.

Portal settings: public.origin, connector.origin, connector.timeout.seconds, assets.directory, staff.file, staff.failed.attempts, staff.lockout.seconds, environment.label, TLS prefixes staff.server and connector.client.

Connector settings: connector.origin, gateway.origin, gateway.timeout.seconds, participant.id, participant.key.id, portal.client.fingerprint (lowercase SHA256 DER), signer.provider, signer.keystore.type, signer.pin.file, signer.pq.alias, signer.ec.alias, response.trust.file, TLS prefixes connector.server and gateway.client. Signer must be nonexportable hardware-backed ML-DSA-65 and ECDSA via existing ResponseSigningBackend provider checks. Separate participant connector credentials from all review, treasury and emergency authorities; enforce institutional policy and network controls. The independently provisioned response trust file has key.id, pq.spki, ec.spki (base64 DER), valid.from, valid.until (ISO instants), revoked (true or false); it is re-read for every response, must be protected and updated atomically.

Staff authentication requires both a registered individual mTLS certificate and an independent staff password. Generate the password verifier using an interactive terminal (no password in command or environment):

```sh
java -cp 'ipn-app/target/lib/*' com.elepay.ipn.proof.PortalService password-hash
```

The owner-only staff properties file maps exact lowercase SHA256 certificate fingerprint to username|iterations|saltBase64|hashBase64|permissions. The generator outputs the middle three fields. Usernames are restricted to ASCII letters, digits, dot, underscore, @ and hyphen. Use different certificates and strong passwords for each person. Permissions are a comma-separated subset of liquidity,events,risk,liquidityAlerts,directory,inquiry.request,inquiry.review,inquiry.finality. No wildcard. Staff policy is re-read every request and changed policy rotates all scope IDs. Remove a certificate entry immediately on revocation and update CA trust as required. Browser prompts for certificate and HTTP Basic password; credentials are verified on every request, not stored in application JS or persistent browser storage by the app. The browser may retain HTTP credentials until closed; use a managed browser, no saved passwords. Enforce network rate limits, managed device access, HSM and certificate lifecycle policies; independent security acceptance and enterprise IdP integration remain required before exposing real banking traffic.

The product supports live participant read dashboards and inquiries only, on configured credentials. It does not yet expose operator, regulatory, onboarding, review approval, emergency controls or maker-checker writes. Existing governance and review commands remain the authority and must not be bypassed. No bank has been provisioned by this change. Actual deployment requires institution certificates, HSM access, network ID and gateway address; do not use test fixture keys. Test-only CI remains separate.

The staff portal applies configurable per-certificate failed-password throttling and logs authenticated read operation names and named staff identities to its process log (not transaction references, bodies, passwords or keys). Collect these logs in an independently protected institutional audit sink. The crypto architecture check permits PBKDF2-HMAC-SHA256 only in PortalService for staff password verification; the payment cryptography allowlist is unchanged.
