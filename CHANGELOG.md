# UNRELEASED

-   **BREAKING**: `X509SignFn` callbacks now receive the `UserId` of the signing
    user as their first argument, before the message to be signed. Existing
    callbacks must be updated to accept `(signingUserId, message)`.
    ([#389](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/389))

-   Update matrix-rust-sdk to `0b5a3e1`, which includes the following changes relevant to these bindings:

    -   `x509CertMatchesUserId` now accepts certificate chains, and ignores all
        but the first certificate.
        ([#7641](https://github.com/matrix-org/matrix-rust-sdk/pull/7641))

    -   [**breaking**] The `RawX509Signer::sign` trait function receives an
        additional argument, giving the user ID of the signing user.
        ([#7648](https://github.com/matrix-org/matrix-rust-sdk/pull/7648))

-   Add `Msc4388IntentData.rawBaseUrl`, which returns the base URL as the exact
    bytes encoded in the QR code. MSC4388 binds the secure channel to these
    exact bytes, so this is the value to use in the additional authenticated
    data. `baseUrl` continues to return a normalised form of the URL, and is
    now `readonly`.
    ([#364](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/364))

-   Clarify in the docs of `QrCodeData.newMsc4388()` that the base URL is
    normalised before being encoded in the QR code, and that
    `intentData.msc4388.rawBaseUrl` should be used to get the encoded value.
    ([#364](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/364))

# matrix-sdk-crypto-wasm v19.3.1

-   **SECURITY** Update matrix-rust-sdk to `0.21.0`, which includes the following changes relevant to these bindings:

    -   MATRIXSEC-2026-1882 (Critical,
        [GHSA-f7mj-mq4w-h54w](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-f7mj-mq4w-h54w))

    -   MATRIXSEC-2026-1897 (Critical,
        [GHSA-45gv-27rj-p9hg](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-45gv-27rj-p9hg))

    -   MATRIXSEC-2026-1903 (Critical,
        [GHSA-847h-2gmw-xp5h](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-847h-2gmw-xp5h))

    -   MATRIXSEC-2026-1894 (Critical,
        [GHSA-88h7-52fr-r3r8](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-88h7-52fr-r3r8))

-   **SECURITY** Update serde_json to `1.0.157`, which includes a fix to [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650).

# matrix-sdk-crypto-wasm v19.3.0

-   Update matrix-rust-sdk to `202a3fe`, which includes the following changes relevant to these bindings:

    -   A dehydration key received via secret pushing is now imported
        directly into the store, provided the sending device is verified.
        ([#7617](https://github.com/matrix-org/matrix-rust-sdk/pull/7617))

    -   After a client successfully verifies against another of the user's
        devices, the dehydration key is now requested via secret gossiping if
        it is not already cached, alongside the cross-signing keys and the
        backup decryption key.
        ([#6909](https://github.com/matrix-org/matrix-rust-sdk/pull/6909))

# matrix-sdk-crypto-wasm v19.2.0

-   Update matrix-rust-sdk to `615b381`, which includes the following changes relevant to these bindings:

    -   The dehydrated device pickle key is now shared, via secret
        gossiping, with the user's other devices that request it.
        ([#7588](https://github.com/matrix-org/matrix-rust-sdk/pull/7588))

    -   Update vodozemac to [v0.12.0](https://github.com/matrix-org/vodozemac/releases/tag/0.12.0).

-   Expose new method `x509CertMatchesUserId`.
    ([#380](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/380))

-   Expose Typescript type definitions for `X509SignFn` and `X509ValidityFn`.
    ([#379](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/379))

# matrix-sdk-crypto-wasm v19.1.0

-   Update matrix-rust-sdk to `0063d31`

    -   Readwrite IndexedDB transactions in the crypto store now request
        "strict" durability, so a transaction only counts as committed once
        its changes have been written to persistent storage.
        ([#7563](https://github.com/matrix-org/matrix-rust-sdk/pull/7563))

    -   Decryption now retains the sticky marker of
        [MSC4354](https://github.com/matrix-org/matrix-spec-proposals/pull/4354)
        on the decrypted event.
        ([#7508](https://github.com/matrix-org/matrix-rust-sdk/pull/7508))

    -   Add `OlmMachine::reset_cross_signing()`, which generates a new
        cross-signing identity without persisting it until the returned
        handle is committed.
        ([#7341](https://github.com/matrix-org/matrix-rust-sdk/pull/7341))

    -   In-room verification requests addressed to another user are now
        ignored, instead of being surfaced to every non-sender member of a
        room with more than two members.
        ([#7269](https://github.com/matrix-org/matrix-rust-sdk/pull/7269))

    -   Automatically close indexeddb connections when the DB is dropped.
        ([#7469](https://github.com/matrix-org/matrix-rust-sdk/pull/7469))

-   Expose the new API as `OlmMachine.resetCrossSigning()` and
    `UncommittedCrossSigningReset`. Unlike `OlmMachine.bootstrapCrossSigning(true)`,
    the new cross-signing identity only replaces the old one in the store once
    `UncommittedCrossSigningReset.commit()` is called, which should happen
    after the server has accepted the signing-keys upload. Abandoning the
    reset, for example at the user-interactive authentication step, leaves
    the old identity in place.
    ([#376](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/376))

-   The released binary is now stripped of debug symbols using `wasm-opt`.
    Developers can refer to GitHub releases going forward for the matching
    unstripped binary and symbol table mapping between them.
    ([#374](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/374))

# matrix-sdk-crypto-wasm v19.0.1

-   Update vodozemac to
    [0.11.2](https://github.com/matrix-org/vodozemac/releases/tag/0.11.2),
    which fixes a panic when decoding Ed25519 keys from Base64, along with
    several zeroization issues.
    ([#366](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/366))

# matrix-sdk-crypto-wasm v19.0.0

-   Update matrix-rust-sdk to `1e54358136b`

    -   SAS verification now cancels with `m.mismatched_commitment` instead of
        `m.key_mismatch` when the public key in the other side's
        `m.key.verification.key` event doesn't match the commitment from its
        `m.key.verification.accept` event, as the spec requires.
        ([#7270](https://github.com/matrix-org/matrix-rust-sdk/pull/7270))
    -   Decrypted `m.room_key` to-device events passed to the application now keep
        their `shared_history` flag. Previously, the flag was dropped when the session
        key was zeroized, so applications always saw it as `false`.
        ([#7256](https://github.com/matrix-org/matrix-rust-sdk/pull/7256))
    -   [**breaking**] The `shared_history` flag of `m.room_key` contents, exported
        room keys and backed-up room keys is now (de)serialized as `shared_history`,
        as defined in the Matrix specification, instead of `m.shared_history`. The
        previous `m.shared_history` name and the unstable
        `org.matrix.msc3061.shared_history` name are still accepted when
        deserializing. Previously, keys from spec-compliant senders were treated as
        not shareable with newly invited users. Versions of the SDK before this
        change do not recognise the `shared_history` name, so they read keys, exports
        and backups written by this version as not shareable.
        ([#7190](https://github.com/matrix-org/matrix-rust-sdk/pull/7190))
    -   Room keys imported from a backup or file export are no longer made undecryptable
        under the `CrossSignedOrLegacy` trust requirement once the sender's device is
        fetched via `/keys/query`. Previously, the device lookup replaced the session's
        sender data with less useful data, dropping its legacy flag, and its events
        failed with "The sending device is not known".
        ([#7172](https://github.com/matrix-org/matrix-rust-sdk/pull/7172))
    -   [**breaking**] Attempting to create a `QrCodeData` with `new_msc4388`
        now returns an error if the rendezvous ID or base URL are longer than
        255 bytes of UTF-8. This complies with
        [MSC4388](https://github.com/matrix-org/matrix-spec-proposals/pull/4388).
        ([#7130](https://github.com/matrix-org/matrix-rust-sdk/pull/7130))

-   Expose the vodozemac HPKE support, which replaces the ECIES module. It
    can be used to establish the secure channel required for QR code login
    described in [MSC4388](https://github.com/matrix-org/matrix-spec-proposals/pull/4388).
    [#310](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/310)
-   Update dependencies to their latest versions.

# matrix-sdk-crypto-wasm v18.9.0

-   Update matrix-rust-sdk to `0.19.1`

    -   (No significant changes for matrix-rust-sdk-crypto)

-   Update matrix-rust-sdk to `0.19.0`

    -   (No significant changes for matrix-rust-sdk-crypto)

# matrix-sdk-crypto-wasm v18.8.0

-   Update matrix-rust-sdk to `6bcb11f`

    -   [**breaking**] `Sas::emoji()` and `Sas::emoji_index()` now return `None` when the emoji method
        was not part of the negotiated short authentication string methods, instead of
        returning an emoji representation the remote side never agreed to display.
        Previously a client that offered only the (mandatory) `decimal` method would
        negotiate `["decimal"]` in the `m.key.verification.accept` event, yet a peer
        built on this crate would still be handed emoji and could show them to its
        user — leaving the two users comparing a decimal string against emoji, two
        incomparable projections of the same SAS bytes.

    -   A user identity whose master key carries a valid X.509 signature
        chaining to one of the configured trust anchors now confers trust
        on that user's devices.

        Previously, such an identity was reported as verified by `UserIdentity::is_verified()`, but its devices would still be
        reported as unverified by `Device::is_verified()`, and the room key
        sharing strategies withheld room keys from them.

        Requires the `experimental-x509-identity-verification` feature and a
        configured X.509 verifier.

    -   [**breaking**] Removed `OwnUserIdentityData::is_identity_verified()`.

        This method asked whether we had verified another user's identity from
        the perspective of our own identity, and so only ever considered
        cross-signing.

        Use `UserIdentity::is_verified()` or `OtherUserIdentity::is_verified()`
        instead, which account for every root of trust we have in that identity,
        including an X.509 signature on its master key.

# matrix-sdk-crypto-wasm v18.7.0

-   Add `OlmMachine.receiveSyncChangesMsc4186`, for processing the encryption
    state from a simplified sliding sync (MSC4186) response. It behaves like
    `receiveSyncChanges`, except that a missing one-time key count means
    "unchanged" rather than "zero keys on the server".
    [#345](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/345)

# matrix-sdk-crypto-wasm v18.6.0

-   Allow providing `rawX509Signer` and `rawX509Validity` to
    `OlmMachine::initialize` and `OlmMachine::initFromStore`, allowing the
    user's identity to be signed using the supplied JavaScript function.
    Both the signer and validity function must be supplied, or neither.
    [#341](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/341)

-   Update matrix-rust-sdk to `64b12e0b80`

    -   Change the return type of X509Signer::validity_not_after to Duration to
        make it easier for downstream crates to implement.
        ([#6904](https://github.com/matrix-org/matrix-rust-sdk/pull/6904))

    -   Make X.509 signing an async operation, meaning that the experimental
        `RawX509Signer::sign` now returns a Future.
        ([#6867](https://github.com/matrix-org/matrix-rust-sdk/pull/6867))

-   Fix `UserIdentity` methods to correctly set up the logging framework while
    they are running.
    ([#340](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/340))

# matrix-sdk-crypto-wasm v18.5.0

-   Add `CheckCode.toDigitNoLeadingZero` to expose the new method of
    calculating ECIES check codes from Vodozemac.
    ([#337](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/337))

-   Update matrix-rust-sdk to `955837c467`:

    -   The `OlmMachine::receive_sync_changes()` method now correctly treats a
        missing one-time key count to mean that zero one-time keys exist on the
        homeserver.
        ([#6780](https://github.com/matrix-org/matrix-rust-sdk/pull/6780))

# matrix-sdk-crypto-wasm v18.4.0

-   Allow providing a CA cert to `OlmMachine.initFromStore` for verifying user
    identities via X.509.
    ([#333](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/333))

-   Update matrix-rust-sdk to `fd95d90bf9f9`:

    -   Experimental X.509-based cross-signing identity verification
        ([#6727](https://github.com/matrix-org/matrix-rust-sdk/pull/6727))

    -   Upgrade Ruma to 0.16.0, fixing a deserialization issue for
        `m.key.verification.accept` events.
        ([#6628](https://github.com/matrix-org/matrix-rust-sdk/pull/6628))

    -   Only keep the latest gossip request for each secret.
        ([#6631](https://github.com/matrix-org/matrix-rust-sdk/pull/6631))

# matrix-sdk-crypto-wasm v18.3.1

-   Update matrix-rust-sdk to `0.18.0`:
    -   Upgrade Ruma to 0.16.0, fixing a deserialization issue for
        `m.key.verification.accept` events.
        ([#6628](https://github.com/matrix-org/matrix-rust-sdk/pull/6628))

# matrix-sdk-crypto-wasm v18.3.0

-   Update matrix-rust-sdk to `0.17.0`:

    -   Check the user ID in the `sender_device_keys` property of Olm-encrypted
        to-device events to prevent sender spoofing by homeserver owners.
        [#6553](https://github.com/matrix-org/matrix-rust-sdk/pull/6553)

        Resolves [GHSA-wfq4-36m3-9g42](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-wfq4-36m3-9g42) / [CVE-2026-45056](https://www.cve.org/CVERecord?id=CVE-2026-45056).

    -   Update to vodozemac 0.10.0 making the `PkEncryption::encrypt` API fallible
        [#6477](https://github.com/matrix-org/matrix-rust-sdk/pull/6477)

# matrix-sdk-crypto-wasm v18.2.0

-   Update matrix-rust-sdk to `c7d44dd`:

    -   Uses stable identifiers for MSC4268 (History Sharing)
        [#6467](https://github.com/matrix-org/matrix-rust-sdk/pull/6467)
    -   Uses stable identifiers for MSC4287 (m.key_backup)
        [#6410](https://github.com/matrix-org/matrix-rust-sdk/pull/6410)

    [#319](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/319)

-   Try to fix release script.
    [#318](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/318)

# matrix-sdk-crypto-wasm v18.1.0

-   Add `OlmMachine.pushSecretToVerifiedDevices` to support
    [MSC4385](https://github.com/matrix-org/matrix-spec-proposals/pull/4385)
    pushing secrets to verified devices.
    [#295](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/295)

-   Update matrix-rust-sdk to `1f3dea7`. Adds support for receiving
    [MSC4385](https://github.com/matrix-org/matrix-spec-proposals/pull/4385)
    pushed secrets.
    [#316](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/316)

-   Update matrix-rust-sdk to `676c81c`.
    The `BackupDecryptionKey.createRandomKey` function now unconditionally
    returns a `BackupDecryptionKey`, instead of a `Result`.
    [#314](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/314)

-   Update matrix-rust-sdk to `950fcd2`. Adapts to the changed interface of
    EncryptedFile from Ruma, but does not change the interface of this crate.
    [#312](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/312)

# matrix-sdk-crypto-wasm v18.0.0

-   **BREAKING:** Refine type declarations to improve developer experience
    and ensure stronger type safety.
    ([#305](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/305))

    -   Adds explicit type definitions to methods that previously lacked them, and refines cases where methods return a union of types to make them more precise.
    -   Deprecates all outdated types previously exposed in `index.d.ts`, which were no longer accurate or reliable.

    These changes are not _strictly_ breaking - they do not affect the underlying Rust bindings - but the compile-time interface has been modified, which necessitates the addition of extra checks to ensure type correctness holds.

-   Add support for storing and querying the rooms that are awaiting
    [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268)
    key bundles.
    ([#299](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/299))
-   **BREAKING**: Add support for [MSC4388](https://github.com/matrix-org/matrix-spec-proposals/pull/4388) in the `QrCodeData` class. `QrCodeMode` has been renamed to `QrCodeIntent`.
    ([#290](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/290)), ([#292](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/292))
-   Update matrix-rust-sdk to `fadfd98be`, which includes:

    -   Add `Store::{store,clear}_room_pending_key_bundle`,
        `CryptoStore::get_pending_key_bundle_details_for_room` and
        `CryptoStore::get_all_rooms_pending_key_bundle`, which can be used by
        applications to track whether they are expecting an
        [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268) key
        bundle.
        ([#6199](https://github.com/matrix-org/matrix-rust-sdk/pull/6199)), ([#6233](https://github.com/matrix-org/matrix-rust-sdk/pull/6233))
    -   Add MSC4388 support to the QrcodeData struct.
        ([#6089](https://github.com/matrix-org/matrix-rust-sdk/pull/6089))
    -   [**BREAKING**] The QrcodeData struct has been reworked in preparation to
        support MSC4388. The fields of the QrcodeData struct are not anymore publicly
        accessible. The `mode_data()` method has been renamed to `intent_data()` and
        returns an MSC-specific struct now. The `rendezvous_url()` method has been
        removed.
        ([#6081](https://github.com/matrix-org/matrix-rust-sdk/pull/6081))
    -   Add MSC4388 support to the QrcodeData struct.
        ([#6089](https://github.com/matrix-org/matrix-rust-sdk/pull/6089))

# matrix-sdk-crypto-wasm v17.1.0

-   Expose two new methods, `has_downloaded_all_room_keys` and `set_has_downloaded_all_room_keys`
    which allow clients to record whether they have downloaded all room keys from key backup for
    a particular room in advance of building an [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268)
    room key bundle.
    ([#287](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/287))

# matrix-sdk-crypto-wasm v17.0.0

-   Expose information about the forwarder for events that were decrypted using a
    key from an [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268)
    key bundle.
    ([#284](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/284/changes))
-   Update matrix-rust-sdk to `97110ed`, which includes:

    -   **BREAKING**: `ShieldStateCode` no longer includes
        `SentInClear`. `VerificationState::to_shield_state_{lax,strict}` never
        returned that code, and so including it in the enum was somewhat misleading.
        ([#5959](https://github.com/matrix-org/matrix-rust-sdk/pull/5959))
    -   Add field `forwarder` of type `ForwarderInfo` to `EncryptionInfo`, which
        exposes information about the forwarder of the keys with which an event was
        encrypted if they were shared as part of an [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268)
        room key bundle.
        ([#5945](https://github.com/matrix-org/matrix-rust-sdk/pull/5945)).
    -   Added a new field `forwarder` to `InboundGroupSession` of type `ForwarderData`,
        which stores information about the forwarder of a session shared in a room key
        bundle under [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268).
        ([#5980](https://github.com/matrix-org/matrix-rust-sdk/pull/5980)
    -   The `OutboundGroupSession` and `OlmMachine` now return the `EncryptionInfo` used
        when encrypting raw events.
        ([#5936](https://github.com/matrix-org/matrix-rust-sdk/pull/5936))
        **Note:** The WASM bindings are not affected by this change.

# matrix-sdk-crypto-wasm v16.0.0

-   Add new property `MegolmDecryptionError.withheldCode`, which returns a withheld
    code such as `m.unverified` if we received a withheld notification for the
    session associated with the UTD event.
    ([#269](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/269/files))

-   Update matrix-rust-sdk to `0.16.0`, which includes:

    Features:

    -   When we receive an inbound Megolm session from two different sources, merge the two copies together to get the best of both.
        ([#5865](https://github.com/matrix-org/matrix-rust-sdk/pull/5865)
    -   When constructing a key bundle for history sharing, if we had received a key bundle ourselves, in which one or more sessions was marked as "history not shared", pass that on to the new user.
        ([#5820](https://github.com/matrix-org/matrix-rust-sdk/pull/5820)
    -   Use new withheld code in key bundles for sessions not marked as
        `shared_history`.
        ([#5807](https://github.com/matrix-org/matrix-rust-sdk/pull/5807)
    -   Improve feedback support for shared history when downloading room key
        bundles.
        ([#5737](https://github.com/matrix-org/matrix-rust-sdk/pull/5737))

    Bugfixes:

    -   Fix a bug which caused encrypted to-device messages from unknown devices to be ignored.
        ([#5763](https://github.com/matrix-org/matrix-rust-sdk/pull/5763))
    -   Fix a bug which caused history shared on invite to be ignored when "exclude insecure devices" was enabled.
        ([#5763](https://github.com/matrix-org/matrix-rust-sdk/pull/5763))
    -   Fix a bug introduced in 0.14.0 which meant that the serialization of the value returned by `OtherUserIdentity::verification_request_content` did not include a `msgtype` field.
        ([#5642](https://github.com/matrix-org/matrix-rust-sdk/pull/5642))

# matrix-sdk-crypto-wasm v15.3.0

-   Add support for experimental encrypted state events, introduce
    `EncryptionSettings:.encryptStateEvents`, `RoomSettings.encryptStateEvents`,
    and `OlmMachine.encryptStateEvent`.
    ([#260](https://github.com/matrix-org/matrix-sdk-crypto-wasm/pull/260/files))

# matrix-sdk-crypto-wasm v15.2.0

-   Update matrix-rust-sdk to 0.14.0, which includes:

    -   When in "exclude insecure devices" mode, refuse to decrypt
        incoming to-device messages from unverified devices, except for some
        exceptions for certain event types. `OlmMachine.receiveSyncChanges` and
        `RehydratedDevice.receiveEvents` now have optional arguments of type
        `DecryptionSettings` to specify the required trust level of senders.
        ([#5319](https://github.com/matrix-org/matrix-rust-sdk/pull/5319)
    -   `Device.encryptToDeviceEvent` now takes an optional argument of type
        `CollectStrategy` to specify the required trust level of recipients.
        ([#5457](https://github.com/matrix-org/matrix-rust-sdk/pull/5457/))
    -   Add support to accept historic room key bundles that arrive out of order,
        i.e. the bundle arrives after the invite has already been accepted.
        ([#5322](https://github.com/matrix-org/matrix-rust-sdk/pull/5322))
    -   Upgrade ruma to 0.13.0
        ([#5623](https://github.com/matrix-org/matrix-rust-sdk/pull/5623))

# matrix-sdk-crypto-wasm v15.1.0

-   Update matrix-rust-sdk to `0.13.0`, which includes:

    -   Add support for received room key bundle data, as required by encrypted history sharing ((MSC4268)[https://github.com/matrix-org/matrix-spec-proposals/pull/4268)). ([#5276](https://github.com/matrix-org/matrix-rust-sdk/pull/5276))

-   Expose experimental new functionality for sharing encrypted room history, per [MSC4268](https://github.com/matrix-org/matrix-spec-proposals/pull/4268). ([#250](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/250))

-   Extend `OlmMachine` constructor functions to accept an optional `logger` instance. This logger is associated with the machine for its lifetime, and used instead of the global `console` to write any log messages from the underlying rust library. Similarly, the legacy store migration functions (in the `Migration` class), and the `StoreHandle` open functions are extended to accept an optional logger, to be used for the duration of that operation. ([#251](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/251))

-   Add a new error code for `MegolmDecryptionError`, `DecryptionErrorCode::MismatchedSender`, indicating that the sender of the event does not match the owner of the device that established the Megolm session. ([#248](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/248))

# matrix-sdk-crypto-wasm v15.0.0

-   Update matrix-rusk-sdk to `0.12.0`, which includes:

    -   Send stable identifier `sender_device_keys` for MSC4147 (Including device
        keys with Olm-encrypted events).
        ([#4964](https://github.com/matrix-org/matrix-rust-sdk/pull/4964))

    -   Check the `sender_device_keys` field on _all_ incoming Olm-encrypted to-device messages
        and ignore any to-device messages which include the field but whose data is invalid
        (as per [MSC4147](https://github.com/matrix-org/matrix-spec-proposals/pull/4147)).
        ([#4922](https://github.com/matrix-org/matrix-rust-sdk/pull/4922))

    -   Fix bug which caused room keys to be unnecessarily rotated on every send in the
        presence of blacklisted/withheld devices in the room.
        ([#4954](https://github.com/matrix-org/matrix-rust-sdk/pull/4954))

    -   Fix [#2729](https://github.com/matrix-org/matrix-rust-sdk/issues/2729) which in rare
        cases can cause room key oversharing.
        ([#4975](https://github.com/matrix-org/matrix-rust-sdk/pull/4975))

-   **BREAKING**: `OlmMachine.receiveSyncChanges` now returns a list of
    `ProcessedToDeviceEvent` instead of a JSON-encoded list of JSON-encoded events.
    This allows making the difference between an event that was sent in clear and
    the same event successfully decrypted.
    ([#236](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/236)), ([#246](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/246))

-   A number of the properties and methods on `DecryptedRoomEvent` no longer return `undefined`
    ([#243](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/243))

-   Add more JS/TS Framework support by adding the ability to choose the URL of wasm files.
    ([#227](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/227))

# matrix-sdk-crypto-wasm v14.2.1

Update matrix-sdk-crypto to `0.11.1`, which includes:

### Security Fixes

-   Check the sender of an event matches owner of session, preventing sender
    spoofing by homeserver owners.
    [13c1d20](https://github.com/matrix-org/matrix-rust-sdk/commit/13c1d2048286bbabf5e7bc6b015aafee98f04d55) (
    High, [GHSA-x958-rvg6-956w](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-x958-rvg6-956w)).

# matrix-sdk-crypto-wasm v14.2.0

-   Log warnings when we fail to parse a backed-up room key
    ([#228](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/228))

# matrix-sdk-crypto-wasm v14.1.0

-   Update matrix-rusk-sdk to `0.11.0`, which includes:

    -   Add support for the shared history flag defined in
        [MSC3061](https://github.com/matrix-org/matrix-spec-proposals/pull/3061).
        The shared history flag is now respected when room keys are received as an
        `m.room_key` event as well as when they are imported from a backup or a file
        export.
        ([#4700](https://github.com/matrix-org/matrix-rust-sdk/pull/4700))

-   Add the `PkEncryption`, `PkDecryption`, `Curve25519SecretKey`, `PkMessage`,
    and `Base64EncodedPkMessage` classes. These types implement the
    `m.megolm_backup.v1.curve25519-aes-sha2` algorithm described in the Matrix
    [spec](https://spec.matrix.org/v1.11/client-server-api/#backup-algorithm-mmegolm_backupv1curve25519-aes-sha2).
    ([#209](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/209))

# matrix-sdk-crypto-wasm v14.0.1

-   Fix a problem, introduced in v14.0.0, which could cause WASM runtime errors
    if the `OlmMachine` was freed while an operation was in flight.
    ([#205](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/205)),
    ([#206](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/206))

# matrix-sdk-crypto-wasm v14.0.0

-   `CollectStrategy.deviceBasedStrategy` is deprecated, and replaced by other methods in `CollectStrategy`.
    ([#194](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/194))

-   **BREAKING**: Improve generated typescript types (`Promise<T>` instead of
    `Promise<any>`, etc).
    ([#193](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/193))

-   Fix a problem, introduced in v12.0.0, when importing the published package as an ESM module, in which some files could be incorrectly interpreted as CommonJS, leading to syntax errors.
    ([#189](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/189))

-   Update matrix-rust-sdk to `0.10.0`, which includes:

    -   Accept stable identifier `sender_device_keys` for MSC4147 (Including device
        keys with Olm-encrypted events).
        ([#4420](https://github.com/matrix-org/matrix-rust-sdk/pull/4420))

    -   Room keys are not shared with unsigned dehydrated devices.
        ([#4551](https://github.com/matrix-org/matrix-rust-sdk/pull/4551))

# matrix-sdk-crypto-wasm v13.0.0

-   Update matrix-rusk-sdk to `0.9.0`.
-   Expose new API `DehydratedDevices.getDehydratedDeviceKey`, `DehydratedDevices.saveDehydratedDeviceKey`
    and `DehydratedDevices.deleteDehydratedDeviceKey` to store/load the dehydrated device pickle key.
    ([#179](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/179))

**BREAKING CHANGES**

-   `DehydratedDevices.keysForUpload` and `DehydratedDevices.rehydrate` now use a `DehydratedDeviceKey` as parameter
    instead of a raw `UInt8Array`. Use `DehydratedDeviceKey.createKeyFromArray` to migrate.
    ([#179](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/179))

# matrix-sdk-crypto-wasm v12.1.0

-   Update matrix-rusk-sdk to `37c17cf854a70f` for the fix for
    https://github.com/matrix-org/matrix-rust-sdk/issues/4424

# matrix-sdk-crypto-wasm v12.0.0

-   Update matrix-rusk-sdk to `e99939db857ca`.
-   The published package is now a proper dual CommonJS/ESM package.
-   The WebAssembly module is now loaded using `fetch` on Web platforms, reducing
    the bundle size significantly, as well as the time it takes to compile it.
    ([#167](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/167)),
    ([#174](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/174)),
    ([#175](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/175))

**BREAKING CHANGES**

-   The WebAssembly module is no longer synchronously loaded on Web platforms
    when used. This means that the `initAsync` function **must** be called before any
    other functions are used. The behaviour is unchanged and still available on
    Node.js.

# matrix-sdk-crypto-wasm v11.0.0

-   Update matrix-rust-sdk to `70bcddfba5e19`.

**BREAKING CHANGES**

-   Remove `SignedCurve25519` variant of `DeviceKeyAlgorithm`.

# matrix-sdk-crypto-wasm v10.1.0

-   Update matrix-rust-sdk to `ce9dc73376b4ee`
-   Update other dependencies

# matrix-sdk-crypto-wasm v10.0.0

**BREAKING CHANGES**

-   Rename `DecryptionErrorCode.SenderIdentityPreviouslyVerified` to
    `SenderIdentityVerificationViolation` (in line with changes to
    matrix-rust-sdk).

-   Rename `UserIdentity` to `OtherUserIdentity` (in line with changes
    to matrix-rust-sdk).

-   Update matrix-rust-sdk to `3558886b9`.

# matrix-sdk-crypto-wasm v9.1.0

-   Update matrix-rust-sdk to `866b6e5f`, which includes:

    -   Change the withheld code for keys not shared due to the `IdentityBasedStrategy`, from `m.unauthorised` to `m.unverified`.
        ([#3985](https://github.com/matrix-org/matrix-rust-sdk/pull/3985))

    -   Improve logging for undecryptable Megolm events.
        ([#3989](https://github.com/matrix-org/matrix-rust-sdk/pull/3989))

# matrix-sdk-crypto-wasm v9.0.0

**BREAKING CHANGES**

-   The `SenderIdentityNotTrusted` value in the `DecryptionErrorCode` was
    replaced with `UnknownSenderDevice`, `UnsignedSenderDevice`, and
    `SenderIdentityPreviouslyVerified` to allow the application to distinguish
    between the different reasons that the sender identity is not trusted.

**Other changes**

-   Add `OlmMachine.markAllTrackedUsersAsDirty` to invalidate the device lists
    for all known users. This is required for [MSC4186](https://github.com/matrix-org/matrix-spec-proposals/pull/4186)
    clients as the server may give up trying to persist device list updates for
    the client at some point, after which the client must treat all devices as dirty.

-   Update matrix-rust-sdk to `2408df8bf`. No changes relevant to these bindings.

# matrix-sdk-crypto-wasm v8.0.0

**BREAKING CHANGES**

-   The format for `EncryptionSettings.sharingStrategy` has changed. It must
    now be created using the `CollectStrategy.deviceBasedStrategy(...)` or
    `CollectStrategy.identityBasedStrategy()` functions.
    ([#141](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/141))
-   The `OlmMachine.decryptRoomEvent` has a new `DecryptionSettings` parameter
    that allows specifying the required sender trust level. If the trust level
    is not met, the decryption will fail. To replicate the old behaviour, use a
    sender trust level of `TrustRequirement.Untrusted`.
    ([#141](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/141))

**Security Fixes**

-   Fix `UserIdentity.isVerified` to take into account our own identity
    [#d8d9dae](https://github.com/matrix-org/matrix-rust-sdk/commit/d8d9dae9d77bee48a2591b9aad9bd2fa466354cc) (Moderate, [GHSA-4qg4-cvh2-crgg](https://github.com/matrix-org/matrix-rust-sdk/security/advisories/GHSA-4qg4-cvh2-crgg)).

**Other changes**

-   Add `(Own)UserIdentity.wasPreviouslyVerified()`,
    `(Own)UserIdentity.withdrawVerification()`, and
    `(Own)UserIdentity.hasVerificationViolation()` to check and manage the state
    of users who were previously verified but are no longer verified.
    ([#141](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/141))
-   Add `UserIdentity.pinCurrentMasterKey()` and
    `UserInfo.identityNeedsUserApproval()` to manage user identity changes.
    ([#141](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/141))
-   `ShieldState` has a new `code` property that is set when the shield state is
    not `None`.
    ([#141](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/141))
-   Add a new API `Device.encryptToDeviceEvent` to encrypt a to-device message using
    Olm.
    ([#101](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/101))

-   Update matrix-rust-sdk to `07aa6d7bc`, which includes:

    -   **NOTE**: this version causes changes to the format of the serialised
        data in the CryptoStore, meaning that, once upgraded, it will not be
        possible to roll back applications to earlier versions without breaking
        user sessions.

    -   Miscellaneous improvements to logging for verification and
        `OwnUserIdentity` updates.
        ([#3949](https://github.com/matrix-org/matrix-rust-sdk/pull/3949))

    -   Add message IDs to all outgoing encrypted to-device messages.
        ([#3776](https://github.com/matrix-org/matrix-rust-sdk/pull/3776))

# matrix-sdk-crypto-wasm v7.0.0

**BREAKING CHANGES**

-   `EncryptionSettings.onlyAllowTrustedDevices` has been replaced with
    `EncryptionSettings.sharingStrategy`, which adds the ability to share only
    with cross-signed devices.
    ([#134](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/134))

**Other changes**

-   Add `OlmMachine.registerRoomKeysWithheldCallback` to notify when we are
    told that room keys have been withheld.
    ([#136](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/136))

-   Update matrix-rust-sdk to `d9b2b53f8`, which includes:

    -   refactor(sdk-crypto): Room key sharing, introduce extensible strategy
        ([#3605](https://github.com/matrix-org/matrix-rust-sdk/pull/3605))

    -   Log the content of received `m.room_key.withheld` to-device events.
        ([#3591](https://github.com/matrix-org/matrix-rust-sdk/pull/3591))

    -   Attempt to decrypt bundled events (reactions and the latest thread reply) if they are found in the unsigned part of an event.
        ([#3468](https://github.com/matrix-org/matrix-rust-sdk/pull/3468))

# matrix-sdk-crypto-wasm v6.2.1

-   Update matrix-rust-sdk to `7b25a1c2f`, which includes fixes to bugs introduced in v6.2.0.
    ([#3651](https://github.com/matrix-org/matrix-rust-sdk/pull/3651))

# matrix-sdk-crypto-wasm v6.2.0

-   Update matrix-rust-sdk to `09d53a52a`, which includes:

    -   Improve the efficiency of objects stored in the crypto store. ([#3645](https://github.com/matrix-org/matrix-rust-sdk/pull/3645))

# matrix-sdk-crypto-wasm v6.1.0

-   Set "creation time" of `OlmAccount`s which were migrated from legacy libolm data to the unix epoch, instead of "now". Fixes https://github.com/element-hq/element-web/issues/27590.
    ([#128](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/128))

-   Update matrix-rust-sdk to `a2235d50c`. No changes relevant to these bindings.

# matrix-sdk-crypto-wasm v6.0.0

**BREAKING CHANGES**

-   Rename the `QrCodeData` related methods so they use camel case.
    ([0d58c688d](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/commit/0d58c688454d40269d93fc4f763b2d1a754ace9d))

-   Rename the `QrCodeData.homeserver_url` method to `QrCodeData.server_name`
    to reflect the changed data stored in the QR code.
    ([#124](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/124))

-   Update matrix-rust-sdk to `9b05d0d82`, which includes:

    -   `Device.requestVerification`, `UserIdentities.requestVerification`, and
        `UserIdentities.verificationRequestContent` is not async anymore.
        ([#3513](https://github.com/matrix-org/matrix-rust-sdk/pull/3513))

    -   Use the server name in the `QrCodeData` instead of the homeserver URL.
        ([#3537](https://github.com/matrix-org/matrix-rust-sdk/pull/3537))

# matrix-sdk-crypto-wasm v5.0.0

**BREAKING CHANGES**

-   `OlmMachine.importBackedUpRoomKeys` now takes a `backupVersion` argument.

**Other changes**

-   Update matrix-rust-sdk to `7e44fbca7`, which includes:

    -   Avoid emitting entries from `identities_stream_raw` and `devices_stream` when
        we receive a `/keys/query` response which shows that no devices changed.
        ([#3442](https://github.com/matrix-org/matrix-rust-sdk/pull/3442)).

    -   Fix to a bug introduced in matrix-sdk-crypto-wasm v4.10.0 which caused
        keys that had been imported from key backup to be backed up again, when
        using the in-memory datastore.

-   Improve the return types of `OlmMachine.{import,export}exportSecretsBundle()`.
    ([#123](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/123))

# matrix-sdk-crypto-wasm v4.10.0

-   Expose new constructor function `OlmMachine.openWithKey()`.
    ([#119](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/119))

-   Add `OlmMachine.importSecretsBundle()` and `OlmMachine.exportSecretsBundle()`
    methods as well as the `SecretsBundle` class to import end-to-end encryption
    secrets in a bundled manner.

-   Expose the vodozemac ECIES support, which can be used to establish the secure
    channel required for QR code login described in [MSC4108](https://github.com/matrix-org/matrix-spec-proposals/pull/4108).

-   Add `QrCodeData` and `QrCodeMode` classes which can be used to parse or
    generate QR codes intended for the QR code login mechanism described in
    [MSC4108](https://github.com/matrix-org/matrix-spec-proposals/pull/4108).

-   Add a constructor for the `Curve25519PublicKey` type. This allows us to
    create a `Curve25519PublicKey` from a Base64 string on the Javascript side.

-   Update matrix-rust-sdk to `d7a887766c`, which includes:

    -   Add data types to parse the QR code data for the QR code login defined in
        [MSC4108](https://github.com/matrix-org/matrix-spec-proposals/pull/4108)

    -   Don't log the private part of the backup key, introduced in [#71136e4](https://github.com/matrix-org/matrix-rust-sdk/commit/71136e44c03c79f80d6d1a2446673bc4d53a2067).

    -   Expose new method `CryptoStore::clear_caches`. ([#3338](https://github.com/matrix-org/matrix-rust-sdk/pull/3338))

# matrix-sdk-crypto-wasm v4.9.0

-   Update matrix-rust-sdk to `ab9e4f73b`.

-   Add `OlmMachine.deviceCreationTimeMs`.
    ([#112](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/112))

# matrix-sdk-crypto-wasm v4.8.0

-   Update matrix-rust-sdk to `6aee1f62bd`, which includes:

    -   Fallback keys are rotated in a time-based manner, instead of waiting for
        the server to tell us that a fallback key got used.
        ([#3151](https://github.com/matrix-org/matrix-rust-sdk/pull/3151))

    -   Log more details about the Olm session after encryption and decryption.
        ([#3242](https://github.com/matrix-org/matrix-rust-sdk/pull/3242))

    -   When Olm message decryption fails, report the error code(s) from the
        failure.
        ([#3212](https://github.com/matrix-org/matrix-rust-sdk/pull/3212))

-   Add `OlmMachine.dehydratedDevices()` and `DehydratedDevices` class to
    support dehydrated devices.
    ([#104](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/104))

-   Fix a problem when using matrix-sdk-crypto-wasm in a webapp running
    in the webpack dev server; when rebuilding, the server would throw an
    error.
    ([#109](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/109))

# matrix-sdk-crypto-wasm v4.7.0

-   Update dependencies, including matrix-rust-sdk to
    88a8a7007ca34408af21c7e0bee81b2c344b155c which provides the
    `_disable-minimum-rotation-period-ms` feature flag.

# matrix-sdk-crypto-wasm v4.6.0

-   Update dependencies, including matrix-rust-sdk to
    dcf00697539321cf4eac5cd4929d45347b947da7
    Use the new export_room_keys_stream method to reduce one copy of the keys
    made during export.

# matrix-sdk-crypto-wasm v4.5.0

-   Update dependencies, including matrix-rust-sdk to
    5957d9603bd8a3f00ddd9a52bda80224c853bcd1 to get
    https://github.com/matrix-org/matrix-rust-sdk/pull/3095 which speeds up the
    schema upgrade v8->v10 again. See
    https://github.com/element-hq/element-web/issues/26948

# matrix-sdk-crypto-wasm v4.4.0

-   Update dependencies, including matrix-rust-sdk to
    87a07d9ee32e576963c2e55889bbb504d4bb4ede to get
    https://github.com/matrix-org/matrix-rust-sdk/pull/3090 which speeds up the
    schema upgrade v8->v10. See
    https://github.com/element-hq/element-web/issues/26948

# matrix-sdk-crypto-wasm v4.3.0

-   Update `matrix-rust-sdk` version (f64af126f1a618969737f6eacc87427db106224e)
    to get https://github.com/matrix-org/matrix-rust-sdk/pull/3073 which
    improves Indexed DB performance by moving to schema v10.

# matrix-sdk-crypto-wasm v4.2.0

-   Update `matrix-rust-sdk` version (f5f8f47667f686d7937d4d31040032281fcf2cfc)

# matrix-sdk-crypto-wasm v4.1.0

-   Add `Unknown` to `EncryptionAlgorithm`, representing unsupported algorithms
    coming from matrix-sdk-crypto's `EventEncryptionAlgorithm`.
    ([#92](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/92))

-   Add new methods `OlmMachine.{get,set}RoomSettings`.
    ([#95](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/95))

-   Add `OlmMachine.registerDevicesUpdatedCallback` to notify when devices have
    been updated.
    ([#88](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/88))

# matrix-sdk-crypto-wasm v4.0.1

-   `PickledInboundGroupSession.sender_signing_key` is now optional.
    ([#89](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/89))

-   Properly encode missing and `Duration` parameters in requests.
    ([#72](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/72))

# matrix-sdk-crypto-wasm v4.0.0

**BREAKING CHANGES**

-   Rename `OlmMachine.init_from_store` introduced in v3.6.0 to
    `OlmMachine.initFromStore`.
    ([#84](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/84))

-   Functions/methods that take a JavaScript `Array` as argument now invalidate the
    items within that array so that they cannot be re-used as soon as
    they are received by the functions/methods. See the patch for affected methods.
    ([#82](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/82/))

**Other changes**

-   Update `wasm-bindgen` to 0.2.89. It allows to remove the `downcast` method.
    It fixes [#51](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/51),
    thus the resulting JavaScript code of `matrix-rust-sdk-crypto-wasm` can
    be minified with no issue now.
    ([#82](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/82/))

-   Report failures to callback when importing backed-up room keys. The
    `progress_listener` callback in the `OlmMachine.importBackedUpRoomKeys`
    function is now called with a third argument, giving the number of invalid
    room keys.
    ([#85](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/85))

# matrix-sdk-crypto-wasm v3.6.0

-   Add a `Migration` class, supporting importing account and session data from
    libolm.
    ([#77](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/77))

-   Add a `StoreHandle` class which can be used to hold a connection to a
    crypto store, and thus improve performance when doing multiple operations
    on the store.
    ([#76](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/76))

-   Update `matrix-rust-sdk` version, with changes including:
    -   Fix for an issue which caused the same keys to be repeatedly backed up.
        ([matrix-rust-sdk#2937](https://github.com/matrix-org/matrix-rust-sdk/pull/2957))
    -   Performance improvement in `markRequestAsSent`.
        ([matrix-rust-sdk#2977](https://github.com/matrix-org/matrix-rust-sdk/pull/2977))
    -   Logging for the open sequence for indexeddb store.
        ([matrix-rust-sdk#2983](https://github.com/matrix-org/matrix-rust-sdk/pull/2983))

# matrix-sdk-crypto-wasm v3.5.0

-   Update matrix-rust-sdk version, providing several changes including a fix
    for occasional freezes (https://github.com/element-hq/element-web/issues/26488).

-   New API `OlmMachine.requestMissingSecretsIfNeeded` that creates an
    outgoing secret request to other sessions.

-   Verification cancel codes for `cancelWithCode` and `cancelInfo.cancelCode`
    are now passed as strings rather than an enum.

# matrix-sdk-crypto-wasm v3.4.0

-   Include Rust symbol names in the generated wasm output.
    ([#65](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/65))

# matrix-sdk-crypto-wasm v3.3.0

-   Add new properties `roomKeyRequestsEnabled` and `roomKeyForwardingEnabled`
    to OlmMachine.
    ([#60](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/60),
    ([matrix-rust-sdk#2902](https://github.com/matrix-org/matrix-rust-sdk/pull/2902))

# matrix-sdk-crypto-wasm v3.2.0

-   Add `timeout_secs` parameters to `OlmMachine.get_user_devices` and
    `OlmMachine.get_device`. ([#60](https://github.com/matrix-org/matrix-rust-sdk-crypto-wasm/pull/60))

-   Improve efficiency of IndexedDB storage of `inbound_group_sessions`.
    ([matrix-rust-sdk#2885](https://github.com/matrix-org/matrix-rust-sdk/pull/2885))

# matrix-sdk-crypto-wasm v3.1.0

-   Improve performance of `OlmMachine.shareRoomKey`.
    ([matrix-rust-sdk#2862](https://github.com/matrix-org/matrix-rust-sdk/pull/2862))

-   `OlmMachine.getMissingSessions`: Don't block waiting for `/keys/query`
    requests on blacklisted servers, and improve performance.
    ([matrix-rust-sdk#2845](https://github.com/matrix-org/matrix-rust-sdk/pull/2845))

-   Various clarifications to the log messages written during encryption operations.
    ([matrix-rust-sdk#2859](https://github.com/matrix-org/matrix-rust-sdk/pull/2859))

-   `OlmMachine.importRoomKeys` is now deprecated in favour of separate
    methods for importing room keys from backup and export,
    `OlmMachine.importBackedUpRoomKeys` and
    `OlmMachine.importExportedRoomKeys`.

-   Minor improvements to the formatting of messages logged to the console.

# matrix-sdk-crypto-wasm v3.0.1

**BREAKING CHANGES**

-   `OlmMachine.bootstrapCrossSigning` no longer returns an array of request
    objects. Rather, it returns a new class (`CrossSigningBootstrapRequests`)
    which contains the request objects within it.

    As part of this work, `SigningKeysUploadRequest` (which was one of the
    types formerly returned by `bootstrapCrossSigning`) has been renamed to
    `UploadSigningKeysRequest` for consistency with the underlying SDK.

## Other changes

-   Devices which have exhausted their one-time-keys will now be correctly
    handled in `/keys/claim` responses (we will register them as "failed" and
    stop attempting to send to them for a while.)

-   Olm decryption operations will no longer log large quantities of data about
    the data `Store`.

# matrix-sdk-crypto-wasm v3.0.0

Do not use this release. It has a [critical bug](https://github.com/matrix-org/matrix-rust-sdk/issues/2802).

# matrix-sdk-crypto-wasm v2.2.0

-   Added bindings versions details to `getVersions()`. Two new fields `git_sha` and
    `git_description` have been included in the returned `Versions` struct.

# matrix-sdk-crypto-wasm v2.1.1

## Changes in the underlying Rust crate

-   Clean up the logging of to-device messages in `share_room_key`. Also fixes
    some `panic` errors which were introduced in v2.1.0.

-   Remove spurious "Unknown outgoing secret request" warning which was logged
    for every outgoing secret request.

-   Various other changes.

# matrix-sdk-crypto-wasm v2.1.0

-   Attach message IDs to outgoing to-device messages, and log the IDs on
    incoming messages.

-   Improve logging output to include more information, including data that is
    attached to tracing spans. Remove the `tracing` feature: tracing support is
    now always included.

-   BugFix: `ToDeviceRequest` returned by `shareRoomKey(..)` always had an `undefined` `id` field.

# matrix-sdk-crypto-wasm v2.0.0

-   Updated rust sdk version to revision [c2bb76029ae6d99c741727e0f87abcd734377016](https://github.com/matrix-org/matrix-rust-sdk/commit/c2bb76029ae6d99c741727e0f87abcd734377016), including:
    -   [Remove dashmap crate usage from matrix-sdk-crypto](https://github.com/matrix-org/matrix-rust-sdk/pull/2669)
    -   [Bugfix for invalidated private cross signing keys not being persisted](https://github.com/matrix-org/matrix-rust-sdk/pull/2676)
-   API Break: `RoomId.localpart` and `RoomId.serverName` have been removed.
-   Add new secrets API `OlmMachine.registerReceiveSecretCallback`,
    `OlmMachine.getSecretsFromInbox`, `OlmMachine.deleteSecretsFromInbox`.

# matrix-sdk-crypto-wasm v1.3.0

-   Add `OlmMachine.registerUserIdentityUpdatedCallback`.
-   Expose new method `OlmMachine.getRoomEventEncryptionInfo`.
-   Update `IndexeddbCryptoStore` to use a single store for outgoing secret
    requests.

# matrix-sdk-crypto-wasm v1.2.2

## Changes in the WASM bindings

-   `OlmMachine.decrypt_room_event()` now throws a
    typed `MegolmDecryptionError` instead of generic `Error`.

# matrix-sdk-crypto-wasm v1.2.1

## Changes in the WASM bindings

-   Expose `version` field of `KeysBackupRequest`.

# matrix-sdk-crypto-wasm v1.2.0

## Changes in the WASM bindings

-   The `BackupKeys` structure returned by `OlmMachine.getBackupKeys` now
    contains a `decryptionKey` property which is is a `BackupDecryptionKey`
    instance.

-   Expose `SignatureVerification.trusted` method.

# matrix-sdk-crypto-wasm v1.1.0

## Changes in the WASM bindings

-   Expose bindings for secure key backup.
-   Expose `OwnUserIdentity.isVerified`.

## Changes in the underlying Rust crate

-   Mark our `OwnUserIdentity` as verified if we successfully import the matching private keys.

# matrix-sdk-crypto-wasm v1.0.1

No functional changes. Fixes for the release process which prevented v1.0.0
being released.

# matrix-sdk-crypto-wasm v1.0.0

Project renamed to `matrix-sdk-crypto-wasm`. No functional changes.

# matrix-sdk-crypto-js v0.1.4

-   Add method `OlmMachine.queryKeysForUsers` to build an out-of-band key
    request.

# matrix-sdk-crypto-js v0.1.3

## Changes in the Javascript bindings

-   Fix bug introduced in v0.1.2 which caused an undocumented change to the results of `OlmMachine.receiveSyncChanges`.

## Changes in the underlying Rust crate

-   Fix a bug which could cause generated one-time-keys not to be persisted.

# matrix-sdk-crypto-js v0.1.2

**WARNING**: this version had a breaking change in the result type of `OlmMachine.receiveSyncChanges`.
This is corrected in v0.1.3.

## Changes in the Javascript bindings

-   Add `Qr.state()` method to inspect the current state of QR code
    verifications.

## Changes in the underlying Rust crate

-   Fix handling of SAS verification start events once we have shown a QR code.

# matrix-sdk-crypto-js v0.1.1

-   Add `verify` method to `Device`.

# matrix-sdk-crypto-js v0.1.0

## Changes in the Javascript bindings

-   In `OlmMachine.getIdentity`, wait a limited time for any in-flight
    device-list updates to complete.

-   Add `VerificationRequest.timeRemainingMillis()`.

## Changes in the underlying Rust crate

-   When rejecting a key-verification request over to-device messages, send the
    `m.key.verification.cancel` to the device that made the request, rather
    than broadcasting to all devices.

# matrix-sdk-crypto-js v0.1.0-alpha.11

## Changes in the Javascript bindings

-   Simplify the response type of `Sas.confirm()`.
-   Add `VerificationRequest.registerChangesCallback()`,
    `Sas.registerChangesCallback()`, and `Qr.registerChangesCallback()`.
-   Add `VerificationRequest.phase()` and `VerificationRequest.getVerification()`.

## Changes in the underlying Rust crate

-   Add support for the `hkdf-hmac-sha256.v2` SAS message authentication code.

-   Ensure that the correct short authentication strings are used when accepting a
    SAS verification with the `Sas::accept()` method.

# matrix-sdk-crypto-js v0.1.0-alpha.10

-   Add `masterKey`, `userSigningKey`, `selfSigningKey` to `UserIdentity` and `OwnUserIdentity`

# matrix-sdk-crypto-js v0.1.0-alpha.9

-   Extend `OlmDevice.markRequestAsSent` to accept responses to
    `SigningKeysUploadRequest`s.
-   Add a missing `const` for compatibility with ECMAScript Module compatibility
    mode.
-   Fix the body of `SignatureUploadRequest`s to match the spec.
-   Add a constructor for `SigningKeysUploadRequest`.

# matrix-sdk-crypto-js v0.1.0-alpha.8

-   `importCrossSigningKeys`: change the parameters to be individual keys
    rather than a `CrossSigningKeyExport` object.
-   Make `unused_fallback_keys` optional in `Machine.receive_sync_changes`

# matrix-sdk-crypto-js v0.1.0-alpha.7

-   Add new accessors `Device.algorithms` and `Device.isSignedByOwner`
-   In `OlmMachine.getUserDevices`, wait a limited time for any in-flight
    device-list updates to complete.

# matrix-sdk-crypto-js v0.1.0-alpha.6

-   Add new accessor `InboundGroupSession.senderKey`.
-   Add a new API, `OlmMachine.registerRoomKeyUpdatedCallback`, which
    applications can use to listen for received room keys.
