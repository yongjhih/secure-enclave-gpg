import XCTest
import CryptoKit
import LocalAuthentication
@testable import SEGPGCore

private final class MockAuthProvider: AuthProvider, @unchecked Sendable {
    var touchIDCalls = 0
    var passkeyCalls = 0
    var nextPasskeySignCount: UInt32 = 1

    func authenticateTouchID(reason: String, reuseDurationSeconds: Int) throws -> LAContext {
        touchIDCalls += 1
        return LAContext()
    }

    func authenticatePasskey(credential: PasskeyCredential, reason: String) throws -> UInt32 {
        passkeyCalls += 1
        defer { nextPasskeySignCount += 1 }
        return nextPasskeySignCount
    }
}

private final class SoftwareTestSigner: SigningBackend, @unchecked Sendable {
    func createKey(authMode: AuthMode, context: LAContext?) throws -> (dataRepresentation: Data, publicKeyX963: Data) {
        let key = P256.Signing.PrivateKey()
        return (key.rawRepresentation, key.publicKey.x963Representation)
    }

    func sign(data: Data, keyBlob: Data, context: LAContext?) throws -> Data {
        let key = try P256.Signing.PrivateKey(rawRepresentation: keyBlob)
        return try key.signature(for: data).rawRepresentation
    }
}

final class SEGPGCoreTests: XCTestCase {

    // MARK: - OpenPGP + Real Secure Enclave + Real GnuPG Verification

    func testOpenPGPWithRealSecureEnclaveAndGnuPGVerify() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }

        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid)
        let creationTime = UInt32(Date().timeIntervalSince1970) - 10
        let material = try OpenPGP.PublicKeyMaterial(creationTime: creationTime, publicKeyX963: pubX963)
        let userID = "SE GPG Test <se-gpg-test@example.com>"

        let (_, armoredPub) = try OpenPGP.buildPublicKeyBlock(material: material, userID: userID) { hashInput in
            try signer.sign(data: hashInput, keyBlob: blob)
        }

        let commitPayload = Data("""
        tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904
        author SE GPG Test <se-gpg-test@example.com> 1700000000 +0800
        committer SE GPG Test <se-gpg-test@example.com> 1700000000 +0800

        Test commit signed by Apple Secure Enclave
        """.utf8)

        let (_, armoredSig) = try OpenPGP.buildDetachedSignature(
            material: material,
            document: commitPayload,
            timestamp: creationTime + 5
        ) { hashInput in
            try signer.sign(data: hashInput, keyBlob: blob)
        }

        // Verify with real GnuPG if installed
        let realGPG = "/opt/homebrew/bin/gpg"
        guard FileManager.default.isExecutableFile(atPath: realGPG) else {
            throw XCTSkip("gpg not found at \(realGPG)")
        }

        let tmpDir = URL(fileURLWithPath: "/tmp/se-gpg-test-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let env = ["GNUPGHOME": tmpDir.path]

        let importRes = runCommand(realGPG, args: ["--batch", "--import"], env: env, stdin: Data(armoredPub.utf8))
        XCTAssertEqual(importRes.status, 0, "gpg --import failed: \(importRes.stderr)")

        let listRes = runCommand(realGPG, args: ["--batch", "--with-colons", "--fingerprint"], env: env)
        XCTAssertEqual(listRes.status, 0)
        XCTAssertTrue(listRes.stdout.contains(material.fingerprintHex()), "Fingerprint mismatch in gpg keyring:\n\(listRes.stdout)")
        XCTAssertTrue(listRes.stdout.contains("nistp256"), "Expected nistp256 curve in gpg output:\n\(listRes.stdout)")

        let msgFile = tmpDir.appendingPathComponent("commit.txt")
        let sigFile = tmpDir.appendingPathComponent("commit.txt.asc")
        try commitPayload.write(to: msgFile)
        try Data(armoredSig.utf8).write(to: sigFile)

        let verifyRes = runCommand(realGPG, args: ["--batch", "--verify", sigFile.path, msgFile.path], env: env)
        XCTAssertEqual(verifyRes.status, 0, "gpg --verify failed: \(verifyRes.stderr)")
        XCTAssertTrue(verifyRes.stderr.contains("Good signature"), "Expected Good signature:\n\(verifyRes.stderr)")
    }

    func testHardwareGatedSecureEnclaveKeyCreation() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }
        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .touchid)
        XCTAssertGreaterThan(blob.count, 300)
        XCTAssertEqual(pubX963.count, 65)
        XCTAssertEqual(pubX963[0], 0x04)
    }

    // MARK: - Agent Session TTL, Hardware Cap, Lock & Re-activation

    func testAgentSessionTTLAndReActivation() throws {
        let tmpDir = URL(fileURLWithPath: "/tmp/se-gpg-sess-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let signer = SoftwareTestSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid, context: nil)
        let material = try OpenPGP.PublicKeyMaterial(creationTime: 1_700_000_000, publicKeyX963: pubX963)

        // Verify TTL > 300s is strictly clamped to 300s hardware max
        let cfg = SEGPGConfig(
            keyID: material.keyIDHex(),
            fingerprint: material.fingerprintHex(),
            userID: "Test <test@example.com>",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid,
            preferredAuth: .touchid,
            ttlSeconds: 9999,
            passkey: PasskeyCredential(
                credentialIDBase64URL: "abc",
                publicKeyX963Base64: pubX963.base64EncodedString(),
                rpID: "localhost",
                signCount: 0,
                label: "Test Passkey"
            )
        )
        XCTAssertEqual(cfg.ttlSeconds, 300)
        try store.saveConfig(cfg)
        try store.saveKeyBlob(blob)

        var fakeNow = Date(timeIntervalSince1970: 1_700_000_000)
        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth, nowProvider: { fakeNow })

        // Initially locked
        XCTAssertFalse(try session.status().unlocked)

        // 1st sign triggers Touch ID once
        _ = try session.sign(data: Data("commit 1".utf8))
        XCTAssertEqual(auth.touchIDCalls, 1)
        XCTAssertTrue(try session.status().unlocked)
        XCTAssertEqual(try session.status().remainingSeconds, 300)

        // 2nd sign 2 minutes later reuses active window (NO new prompt)
        fakeNow = fakeNow.addingTimeInterval(120)
        _ = try session.sign(data: Data("commit 2".utf8))
        XCTAssertEqual(auth.touchIDCalls, 1)
        XCTAssertEqual(try session.status().remainingSeconds, 180)

        // Advance past 5-minute hardware window -> expired!
        fakeNow = fakeNow.addingTimeInterval(181)
        XCTAssertFalse(try session.status().unlocked)

        // Re-activate via Passkey in hybrid mode
        let st = try session.unlock(method: .passkey)
        XCTAssertTrue(st.unlocked)
        XCTAssertEqual(st.unlockedBy, "passkey")
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)

        // Sign within passkey window -> no additional prompt
        _ = try session.sign(data: Data("commit 3".utf8))
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)

        // Manual lock forces fresh auth
        session.lock()
        XCTAssertFalse(try session.status().unlocked)
        _ = try session.sign(data: Data("commit 4".utf8))
        XCTAssertEqual(auth.touchIDCalls, 2)
    }

    func testStrictTouchIDModeWithPasskeyEnforces2FA() throws {
        let tmpDir = URL(fileURLWithPath: "/tmp/se-gpg-2fa-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = ConfigStore(homeDir: tmpDir)
        let signer = SoftwareTestSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .touchid, context: nil)
        let material = try OpenPGP.PublicKeyMaterial(creationTime: 1_700_000_000, publicKeyX963: pubX963)

        let cfg = SEGPGConfig(
            keyID: material.keyIDHex(),
            fingerprint: material.fingerprintHex(),
            userID: "Strict <strict@example.com>",
            creationTime: 1_700_000_000,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .touchid,
            preferredAuth: .touchid,
            ttlSeconds: 300,
            passkey: PasskeyCredential(
                credentialIDBase64URL: "cred1",
                publicKeyX963Base64: pubX963.base64EncodedString(),
                rpID: "localhost",
                signCount: 0,
                label: "YubiKey"
            )
        )
        try store.saveConfig(cfg)
        try store.saveKeyBlob(blob)

        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth)
        let st = try session.unlock(method: .passkey)
        XCTAssertEqual(st.unlockedBy, "passkey+touchid")
        XCTAssertEqual(auth.passkeyCalls, 1)
        XCTAssertEqual(auth.touchIDCalls, 1)
    }

    // MARK: - WebAuthn CBOR / COSE / ECDSA Verification Tests

    func testWebAuthnRegistrationAndAssertionVerification() throws {
        let passkeyPrivate = P256.Signing.PrivateKey()
        let x963 = passkeyPrivate.publicKey.x963Representation
        let xCoord = Data(x963[1..<33])
        let yCoord = Data(x963[33..<65])
        let credID = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])

        // Build COSE ES256 map: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        var cose = Data([0xA5]) // map(5)
        cose.append(contentsOf: [0x01, 0x02])       // 1: 2 (EC2)
        cose.append(contentsOf: [0x03, 0x26])       // 3: -7 (ES256; -1 - 6 = -7)
        cose.append(contentsOf: [0x20, 0x01])       // -1: 1 (P-256)
        cose.append(contentsOf: [0x21, 0x58, 0x20]) // -2: bytes(32)
        cose.append(xCoord)
        cose.append(contentsOf: [0x22, 0x58, 0x20]) // -3: bytes(32)
        cose.append(yCoord)

        // Build authData for registration
        let rpHash = Data(SHA256.hash(data: Data("localhost".utf8)))
        var regAuthData = Data()
        regAuthData.append(rpHash)
        regAuthData.append(0x45) // UP(0x01) | UV(0x04) | AT(0x40)
        regAuthData.append(contentsOf: [0x00, 0x00, 0x00, 0x01]) // signCount = 1
        regAuthData.append(Data(repeating: 0xAA, count: 16))     // AAGUID
        regAuthData.append(contentsOf: [0x00, UInt8(credID.count)])
        regAuthData.append(credID)
        regAuthData.append(cose)

        // Build CBOR attestationObject: {"fmt": "none", "authData": regAuthData}
        var attObj = Data([0xA2])
        // "fmt": "none"
        attObj.append(0x63); attObj.append(Data("fmt".utf8))
        attObj.append(0x64); attObj.append(Data("none".utf8))
        // "authData": bstr
        attObj.append(0x68); attObj.append(Data("authData".utf8))
        attObj.append(0x58); attObj.append(UInt8(regAuthData.count))
        attObj.append(regAuthData)

        let regChallenge = WebAuthnVerifier.randomChallenge()
        let origin = "http://localhost:54321"
        let regClientData = Data("""
        {"type":"webauthn.create","challenge":"\(regChallenge.base64URLEncodedString())","origin":"\(origin)"}
        """.utf8)

        let cred = try WebAuthnVerifier.verifyRegistration(
            clientDataJSON: regClientData,
            attestationObject: attObj,
            expectedChallenge: regChallenge,
            expectedOrigin: origin,
            expectedRPID: "localhost",
            label: "Unit Test Passkey"
        )
        XCTAssertEqual(cred.credentialIDBase64URL, credID.base64URLEncodedString())
        XCTAssertEqual(cred.publicKeyX963Base64, x963.base64EncodedString())
        XCTAssertEqual(cred.signCount, 1)

        // Now test assertion verification
        let authChallenge = WebAuthnVerifier.randomChallenge()
        let authClientData = Data("""
        {"type":"webauthn.get","challenge":"\(authChallenge.base64URLEncodedString())","origin":"\(origin)"}
        """.utf8)
        var assertionAuthData = Data()
        assertionAuthData.append(rpHash)
        assertionAuthData.append(0x05) // UP | UV
        assertionAuthData.append(contentsOf: [0x00, 0x00, 0x00, 0x02]) // signCount = 2

        var signedPayload = Data(assertionAuthData)
        signedPayload.append(Data(SHA256.hash(data: authClientData)))
        let derSig = try passkeyPrivate.signature(for: signedPayload).derRepresentation

        let newCount = try WebAuthnVerifier.verifyAssertion(
            credential: cred,
            credentialID: credID,
            clientDataJSON: authClientData,
            authenticatorData: assertionAuthData,
            signatureDER: derSig,
            expectedChallenge: authChallenge,
            expectedOrigin: origin
        )
        XCTAssertEqual(newCount, 2)

        // Negative: challenge mismatch
        XCTAssertThrowsError(try WebAuthnVerifier.verifyAssertion(
            credential: cred,
            credentialID: credID,
            clientDataJSON: authClientData,
            authenticatorData: assertionAuthData,
            signatureDER: derSig,
            expectedChallenge: WebAuthnVerifier.randomChallenge(),
            expectedOrigin: origin
        ))

        // Negative: signCount rollback
        var updatedCred = cred
        updatedCred.signCount = 5
        XCTAssertThrowsError(try WebAuthnVerifier.verifyAssertion(
            credential: updatedCred,
            credentialID: credID,
            clientDataJSON: authClientData,
            authenticatorData: assertionAuthData,
            signatureDER: derSig,
            expectedChallenge: authChallenge,
            expectedOrigin: origin
        ))

        // Negative: missing UV flag
        var noUVAuthData = assertionAuthData
        noUVAuthData[32] = 0x01 // UP only, no UV
        var noUVPayload = Data(noUVAuthData)
        noUVPayload.append(Data(SHA256.hash(data: authClientData)))
        let noUVSig = try passkeyPrivate.signature(for: noUVPayload).derRepresentation
        XCTAssertThrowsError(try WebAuthnVerifier.verifyAssertion(
            credential: cred,
            credentialID: credID,
            clientDataJSON: authClientData,
            authenticatorData: noUVAuthData,
            signatureDER: noUVSig,
            expectedChallenge: authChallenge,
            expectedOrigin: origin
        ))
    }

    // MARK: - GPG CLI Parser Tests

    func testGPGCLIParser() {
        let signParsed = GPGCLIParser.parse(["--status-fd=2", "-bsau", "0123456789ABCDEF"])
        XCTAssertTrue(signParsed.isGitSignOperation)
        XCTAssertTrue(signParsed.isDetachSign)
        XCTAssertTrue(signParsed.isArmor)
        XCTAssertEqual(signParsed.statusFD, 2)
        XCTAssertEqual(signParsed.localUser, "0123456789ABCDEF")

        let verifyParsed = GPGCLIParser.parse(["--keyid-format=long", "--status-fd=1", "--verify", "/tmp/sig", "-"])
        XCTAssertFalse(verifyParsed.isGitSignOperation)
        XCTAssertTrue(verifyParsed.isVerify)
        XCTAssertEqual(verifyParsed.statusFD, 1)
    }

    // MARK: - End-to-End Real `git commit -S` + `git verify-commit` Test

    func testEndToEndGitCommitAndVerifyWithAgentSocket() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }
        let realGPG = "/opt/homebrew/bin/gpg"
        guard FileManager.default.isExecutableFile(atPath: realGPG) else {
            throw XCTSkip("gpg not found at \(realGPG)")
        }

        // Locate built se-gpg binary next to test bundle
        let bundleURL = Bundle(for: type(of: self)).bundleURL
        let binDir = bundleURL.deletingLastPathComponent()
        let seGPGBin = binDir.appendingPathComponent("se-gpg")
        guard FileManager.default.isExecutableFile(atPath: seGPGBin.path) else {
            throw XCTSkip("se-gpg binary not found at \(seGPGBin.path)")
        }

        let tmpRoot = URL(fileURLWithPath: "/tmp/se-gpg-e2e-\(UUID().uuidString.prefix(8))")
        let seHome = tmpRoot.appendingPathComponent("se")
        let gpgHome = tmpRoot.appendingPathComponent("gpg")
        let repoDir = tmpRoot.appendingPathComponent("repo")
        try FileManager.default.createDirectory(at: seHome, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: gpgHome, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: repoDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let store = ConfigStore(homeDir: seHome)
        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid)
        let created = UInt32(Date().timeIntervalSince1970) - 5
        let material = try OpenPGP.PublicKeyMaterial(creationTime: created, publicKeyX963: pubX963)
        let userID = "E2E Tester <e2e@example.com>"

        let (_, armoredPub) = try OpenPGP.buildPublicKeyBlock(material: material, userID: userID) { hashInput in
            try signer.sign(data: hashInput, keyBlob: blob)
        }

        let cfg = SEGPGConfig(
            keyID: material.keyIDHex(),
            fingerprint: material.fingerprintHex(),
            userID: userID,
            creationTime: created,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid,
            preferredAuth: .touchid,
            ttlSeconds: 300,
            realGPGPath: realGPG
        )
        try store.saveKeyBlob(blob)
        try store.saveConfig(cfg)
        try store.savePublicKeyArmor(armoredPub)

        // Import public key into isolated GNUPGHOME
        let imp = runCommand(realGPG, args: ["--batch", "--import"], env: ["GNUPGHOME": gpgHome.path], stdin: Data(armoredPub.utf8))
        XCTAssertEqual(imp.status, 0, imp.stderr)

        // Start real AgentServer on Unix domain socket with MockAuthProvider so no GUI dialog pops up during test
        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth)
        let server = AgentServer(store: store, session: session)
        let serverStarted = DispatchSemaphore(value: 0)
        let serverThread = Thread {
            serverStarted.signal()
            try? server.start()
        }
        serverThread.start()
        serverStarted.wait()
        // Wait briefly for agent.sock
        for _ in 0..<40 {
            if FileManager.default.fileExists(atPath: store.socketURL.path) { break }
            usleep(25_000)
        }
        defer {
            let client = AgentClient(store: store)
            _ = try? client.send(AgentRequest(action: .shutdown), autoStart: false)
        }

        let gitEnv = [
            "SE_GPG_HOME": seHome.path,
            "GNUPGHOME": gpgHome.path,
            "SE_GPG_REAL_GPG": realGPG
        ]

        XCTAssertEqual(runCommand("/usr/bin/git", args: ["init"], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.name", "E2E Tester"], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.email", "e2e@example.com"], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "gpg.format", "openpgp"], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "gpg.program", seGPGBin.path], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.signingkey", cfg.keyID], cwd: repoDir, env: gitEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "commit.gpgsign", "true"], cwd: repoDir, env: gitEnv).status, 0)

        // Commit 1 -> triggers 1 auth
        try Data("hello 1\n".utf8).write(to: repoDir.appendingPathComponent("a.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "a.txt"], cwd: repoDir, env: gitEnv).status, 0)
        let c1 = runCommand("/usr/bin/git", args: ["commit", "-m", "Commit 1"], cwd: repoDir, env: gitEnv)
        XCTAssertEqual(c1.status, 0, "git commit 1 failed:\nstdout: \(c1.stdout)\nstderr: \(c1.stderr)")
        XCTAssertEqual(auth.touchIDCalls, 1)

        // Commit 2 within 5m window -> NO extra auth!
        try Data("hello 2\n".utf8).write(to: repoDir.appendingPathComponent("b.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "b.txt"], cwd: repoDir, env: gitEnv).status, 0)
        let c2 = runCommand("/usr/bin/git", args: ["commit", "-m", "Commit 2"], cwd: repoDir, env: gitEnv)
        XCTAssertEqual(c2.status, 0, "git commit 2 failed:\nstdout: \(c2.stdout)\nstderr: \(c2.stderr)")
        XCTAssertEqual(auth.touchIDCalls, 1, "Second commit inside TTL window should not re-prompt!")

        // Verify both commits using real `git verify-commit`
        let v1 = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD~1"], cwd: repoDir, env: gitEnv)
        XCTAssertEqual(v1.status, 0, "verify-commit HEAD~1 failed: \(v1.stderr)")
        XCTAssertTrue(v1.stderr.contains("Good signature"), v1.stderr)

        let v2 = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD"], cwd: repoDir, env: gitEnv)
        XCTAssertEqual(v2.status, 0, "verify-commit HEAD failed: \(v2.stderr)")
        XCTAssertTrue(v2.stderr.contains("Good signature"), v2.stderr)
    }

    func testTCPBridgeAuthAndRemoteContainerClientGitCommit() throws {
        guard SecureEnclaveSigner.isAvailable else {
            throw XCTSkip("Secure Enclave unavailable")
        }
        let realGPG = "/opt/homebrew/bin/gpg"
        guard FileManager.default.isExecutableFile(atPath: realGPG) else {
            throw XCTSkip("gpg not found at \(realGPG)")
        }

        // Locate bin/se-gpg-remote from repo root
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let remoteClient = repoRoot.appendingPathComponent("bin/se-gpg-remote")
        guard FileManager.default.fileExists(atPath: remoteClient.path) else {
            throw XCTSkip("bin/se-gpg-remote not found at \(remoteClient.path)")
        }

        let tmpRoot = URL(fileURLWithPath: "/tmp/se-gpg-tcp-\(UUID().uuidString.prefix(8))")
        let seHome = tmpRoot.appendingPathComponent("se")
        let gpgHome = tmpRoot.appendingPathComponent("gpg")
        let repoDir = tmpRoot.appendingPathComponent("repo")
        try FileManager.default.createDirectory(at: seHome, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: gpgHome, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: repoDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let store = ConfigStore(homeDir: seHome)
        let signer = SecureEnclaveSigner()
        let (blob, pubX963) = try signer.createKey(authMode: .hybrid)
        let created = UInt32(Date().timeIntervalSince1970) - 5
        let material = try OpenPGP.PublicKeyMaterial(creationTime: created, publicKeyX963: pubX963)
        let userID = "Container Tester <container@example.com>"

        let (_, armoredPub) = try OpenPGP.buildPublicKeyBlock(material: material, userID: userID) { hashInput in
            try signer.sign(data: hashInput, keyBlob: blob)
        }
        let cfg = SEGPGConfig(
            keyID: material.keyIDHex(),
            fingerprint: material.fingerprintHex(),
            userID: userID,
            creationTime: created,
            publicKeyX963Base64: pubX963.base64EncodedString(),
            authMode: .hybrid,
            preferredAuth: .touchid,
            ttlSeconds: 300,
            realGPGPath: realGPG
        )
        try store.saveKeyBlob(blob)
        try store.saveConfig(cfg)
        try store.savePublicKeyArmor(armoredPub)

        let imp = runCommand(realGPG, args: ["--batch", "--import"], env: ["GNUPGHOME": gpgHome.path], stdin: Data(armoredPub.utf8))
        XCTAssertEqual(imp.status, 0, imp.stderr)

        // Start AgentServer with ephemeral localhost TCP bridge (port 0)
        let auth = MockAuthProvider()
        let session = AgentSession(store: store, signer: signer, authProvider: auth)
        let server = AgentServer(store: store, session: session, tcpPort: 0)
        let started = DispatchSemaphore(value: 0)
        Thread {
            started.signal()
            try? server.start()
        }.start()
        started.wait()
        for _ in 0..<40 {
            if FileManager.default.fileExists(atPath: store.bridgePortURL.path) { break }
            usleep(25_000)
        }
        defer {
            let client = AgentClient(store: store)
            _ = try? client.send(AgentRequest(action: .shutdown), autoStart: false)
        }

        let portStr = try String(contentsOf: store.bridgePortURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let token = try String(contentsOf: store.bridgeTokenURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)

        // 1. Wrong token must be rejected
        let badRes = runCommand("/usr/bin/python3", args: [remoteClient.path, "status"], env: [
            "SE_GPG_AGENT_HOST": "127.0.0.1",
            "SE_GPG_AGENT_PORT": portStr,
            "SE_GPG_BRIDGE_TOKEN": "wrong-token"
        ])
        XCTAssertNotEqual(badRes.status, 0)
        XCTAssertTrue(badRes.stderr.contains("Unauthorized"), badRes.stderr)

        // 2. Valid token works for remote `git commit -S` -> verified by real gpg!
        let remoteEnv = [
            "SE_GPG_HOME": seHome.path,
            "SE_GPG_AGENT_HOST": "127.0.0.1",
            "SE_GPG_AGENT_PORT": portStr,
            "SE_GPG_BRIDGE_TOKEN": token,
            "GNUPGHOME": gpgHome.path,
            "SE_GPG_REAL_GPG": realGPG
        ]
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["init"], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.name", "Container Tester"], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.email", "container@example.com"], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "gpg.format", "openpgp"], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "gpg.program", remoteClient.path], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "user.signingkey", cfg.keyID], cwd: repoDir, env: remoteEnv).status, 0)
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["config", "commit.gpgsign", "true"], cwd: repoDir, env: remoteEnv).status, 0)

        try Data("from container\n".utf8).write(to: repoDir.appendingPathComponent("docker.txt"))
        XCTAssertEqual(runCommand("/usr/bin/git", args: ["add", "docker.txt"], cwd: repoDir, env: remoteEnv).status, 0)
        let commitRes = runCommand("/usr/bin/git", args: ["commit", "-m", "Signed from container over TCP bridge"], cwd: repoDir, env: remoteEnv)
        XCTAssertEqual(commitRes.status, 0, "Remote commit failed:\n\(commitRes.stdout)\n\(commitRes.stderr)")

        let verifyRes = runCommand("/usr/bin/git", args: ["verify-commit", "HEAD"], cwd: repoDir, env: remoteEnv)
        XCTAssertEqual(verifyRes.status, 0, "verify-commit failed:\n\(verifyRes.stderr)")
        XCTAssertTrue(verifyRes.stderr.contains("Good signature"), verifyRes.stderr)
    }

    // MARK: - Helper

    private func runCommand(
        _ path: String,
        args: [String],
        cwd: URL? = nil,
        env: [String: String] = [:],
        stdin: Data? = nil
    ) -> (status: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        if let cwd { proc.currentDirectoryURL = cwd }
        var fullEnv = ProcessInfo.processInfo.environment
        fullEnv["LC_ALL"] = "C"
        fullEnv["LANG"] = "C"
        for (k, v) in env { fullEnv[k] = v }
        proc.environment = fullEnv

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        if let stdin {
            let inPipe = Pipe()
            proc.standardInput = inPipe
            try? proc.run()
            inPipe.fileHandleForWriting.write(stdin)
            inPipe.fileHandleForWriting.closeFile()
        } else {
            try? proc.run()
        }
        proc.waitUntilExit()
        let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (proc.terminationStatus, out, err)
    }
}
