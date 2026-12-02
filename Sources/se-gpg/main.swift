import Foundation
import SEGPGCore
import Darwin

let appVersion = "0.1.0"

let knownSubcommands: Set<String> = [
    "init", "status", "unlock", "lock", "export-public",
    "passkey", "config", "setup-git", "agent", "help", "version"
]

func printUsage() {
    let text = """
    se-gpg v\(appVersion) — OpenPGP (ECDSA P-256) Git Signing backed by macOS Secure Enclave

    USAGE:
      se-gpg init [options]              Generate a Secure Enclave P-256 GPG key
        --name <NAME>                    User name (defaults to `git config user.name`)
        --email <EMAIL>                  User email (defaults to `git config user.email`)
        --auth-mode <touchid|hybrid>     Hardware ACL mode (default: touchid)
                                           touchid: Secure Enclave enforces hardware .userPresence
                                           hybrid:  Non-exportable SE key, unlock via Touch ID OR Passkey
        --ttl <1..300>                   Auto-sign window in seconds (default & max: 300 = 5m)
        --setup-git                      Configure global git signing settings automatically
        --no-import-gpg                  Skip importing public key into local gpg keyring
        --force                          Overwrite existing key in $SE_GPG_HOME

      se-gpg status                      Show key info, hardware mode, and remaining unlock time
      se-gpg unlock [--touchid|--passkey] Activate signing session (valid up to 5 minutes)
      se-gpg lock                        Immediately lock & invalidate active session
      se-gpg export-public               Print ASCII-armored OpenPGP public key (for GitHub)

      se-gpg passkey register [--label <NAME>]  Register a WebAuthn/FIDO2 Passkey via localhost
      se-gpg passkey auth                       Test Passkey verification
      se-gpg passkey remove                     Remove registered Passkey

      se-gpg config [--ttl <1..300>] [--prefer-auth <touchid|passkey>]
      se-gpg setup-git [--global|--local]       Configure git gpg.program & commit.gpgsign
      se-gpg agent [--foreground] [--tcp-port <PORT>] [--stop]
                                                Manage local signing agent & Docker TCP bridge

    GIT COMPATIBILITY:
      When invoked with gpg flags (e.g. `--status-fd=2 -bsau <KEYID>`), se-gpg acts as a
      drop-in `gpg.program`. Signing uses Secure Enclave; `--verify` delegates to real `gpg`.
    """
    print(text)
}

func stderrPrint(_ message: String) {
    fputs(message + "\n", stderr)
}

func runProcessCapture(_ path: String, args: [String], stdinData: Data? = nil) -> (Int32, String, String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = args
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    if let stdinData {
        let inPipe = Pipe()
        proc.standardInput = inPipe
        do {
            try proc.run()
            inPipe.fileHandleForWriting.write(stdinData)
            inPipe.fileHandleForWriting.closeFile()
        } catch {
            return (1, "", error.localizedDescription)
        }
    } else {
        do {
            try proc.run()
        } catch {
            return (1, "", error.localizedDescription)
        }
    }
    proc.waitUntilExit()
    let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    return (proc.terminationStatus, out.trimmingCharacters(in: .whitespacesAndNewlines), err.trimmingCharacters(in: .whitespacesAndNewlines))
}

func execRealGPG(store: ConfigStore, args: [String]) -> Never {
    let config = try? store.loadConfig()
    let realGPG = store.resolveRealGPGPath(config: config)
    let cArgs = ([realGPG] + args).map { strdup($0) } + [nil]
    execv(realGPG, cArgs)
    stderrPrint("se-gpg: failed to exec real gpg at \(realGPG): \(String(cString: strerror(errno)))")
    exit(127)
}

func writeToFD(_ fd: Int32, _ text: String) {
    let data = Data(text.utf8)
    data.withUnsafeBytes { ptr in
        guard let base = ptr.baseAddress else { return }
        var written = 0
        while written < data.count {
            let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
            if n <= 0 { break }
            written += n
        }
    }
}

func resolveInstalledExecutablePath() -> String {
    var size: UInt32 = 1024
    var buf = [CChar](repeating: 0, count: Int(size))
    if _NSGetExecutablePath(&buf, &size) == 0 {
        let raw = String(cString: buf)
        return URL(fileURLWithPath: raw).standardizedFileURL.path
    }
    return URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path
}

// MARK: - Subcommands

func cmdInit(store: ConfigStore, args: [String]) throws {
    var name: String?
    var email: String?
    var authMode: AuthMode = .touchid
    var ttl = SEGPGConfig.defaultTTLSeconds
    var setupGit = false
    var importGPG = true
    var force = false

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--name":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--name") }
            name = args[i]
        case "--email":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--email") }
            email = args[i]
        case "--auth-mode":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--auth-mode") }
            guard let m = AuthMode(rawValue: args[i].lowercased()) else {
                throw CLIError.invalidArgument("--auth-mode must be `touchid` or `hybrid`")
            }
            authMode = m
        case "--ttl":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--ttl") }
            guard let parsed = Int(args[i]), parsed >= 1 else {
                throw CLIError.invalidArgument("--ttl must be an integer between 1 and 300")
            }
            if parsed > SEGPGConfig.maxHardwareTTLSeconds {
                stderrPrint("[se-gpg] Note: TTL capped at hardware maximum \(SEGPGConfig.maxHardwareTTLSeconds)s (5 minutes).")
            }
            ttl = SEGPGConfig.clampTTL(parsed)
        case "--setup-git":
            setupGit = true
        case "--no-import-gpg":
            importGPG = false
        case "--force":
            force = true
        default:
            throw CLIError.invalidArgument("Unknown option for init: \(args[i])")
        }
        i += 1
    }

    if store.isInitialized && !force {
        throw ConfigStoreError.alreadyInitialized(store.homeDir)
    }

    if name == nil {
        let (_, gitName, _) = runProcessCapture("/usr/bin/git", args: ["config", "--get", "user.name"])
        if !gitName.isEmpty { name = gitName }
    }
    if email == nil {
        let (_, gitEmail, _) = runProcessCapture("/usr/bin/git", args: ["config", "--get", "user.email"])
        if !gitEmail.isEmpty { email = gitEmail }
    }
    guard let finalName = name, !finalName.isEmpty, let finalEmail = email, !finalEmail.isEmpty else {
        throw CLIError.invalidArgument("Could not determine name/email. Provide --name and --email or configure git user.name/user.email.")
    }

    let userID = "\(finalName) <\(finalEmail)>"
    guard SecureEnclaveSigner.isAvailable else {
        throw SecureEnclaveError.unavailable
    }

    // Stop running agent if overwriting
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    if client.isRunning() {
        _ = try? client.send(AgentRequest(action: .shutdown), autoStart: false)
    }

    let signer = SecureEnclaveSigner()
    let creationTime = UInt32(Date().timeIntervalSince1970)

    // In touchid mode, authenticate once up-front so creating & self-signing uses a single Touch ID tap.
    let authContext = (authMode == .touchid)
        ? try SecureEnclaveSigner.authenticateTouchID(
            reason: "Create & self-certify Secure Enclave GPG key for \(userID)",
            reuseDurationSeconds: ttl
        )
        : nil

    let (blob, pubX963) = try signer.createKey(authMode: authMode, context: authContext)
    let material = try OpenPGP.PublicKeyMaterial(creationTime: creationTime, publicKeyX963: pubX963)

    let (_, armoredPub) = try OpenPGP.buildPublicKeyBlock(material: material, userID: userID) { hashInput in
        try signer.sign(data: hashInput, keyBlob: blob, context: authContext)
    }

    let realGPG = store.resolveRealGPGPath()
    let config = SEGPGConfig(
        keyID: material.keyIDHex(),
        fingerprint: material.fingerprintHex(),
        userID: userID,
        creationTime: creationTime,
        publicKeyX963Base64: pubX963.base64EncodedString(),
        authMode: authMode,
        preferredAuth: .touchid,
        ttlSeconds: ttl,
        passkey: nil,
        realGPGPath: FileManager.default.isExecutableFile(atPath: realGPG) ? realGPG : nil
    )

    try store.saveKeyBlob(blob)
    try store.saveConfig(config)
    try store.savePublicKeyArmor(armoredPub)

    print("Initialized Secure Enclave OpenPGP key!")
    print("  User ID:     \(userID)")
    print("  Key ID:      \(config.keyID)")
    print("  Fingerprint: \(config.fingerprint)")
    print("  Auth Mode:   \(config.authMode.rawValue) (TTL cap: \(config.ttlSeconds)s)")
    print("  Home Dir:    \(store.homeDir.path)")

    if importGPG && FileManager.default.isExecutableFile(atPath: realGPG) {
        let (code, _, err) = runProcessCapture(realGPG, args: ["--batch", "--import"], stdinData: Data(armoredPub.utf8))
        if code == 0 {
            print("  GPG Keyring: Imported public key into \(realGPG) (for `git verify-commit`)")
        } else {
            stderrPrint("[se-gpg] Warning: gpg --import exited with \(code): \(err)")
        }
    }

    if setupGit {
        try cmdSetupGit(store: store, args: ["--global"])
    }

    print("\nNext step: upload your public key to GitHub:")
    print("  se-gpg export-public | gh gpg-key add -")
}

func cmdStatus(store: ConfigStore) throws {
    let config = try store.loadConfig()
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())

    if let resp = try? client.send(AgentRequest(action: .status), autoStart: false),
       resp.ok, let st = resp.status {
        print("se-gpg status:")
        print("  Agent:        running (pid \(st.pid))")
        print("  Session:      \(st.unlocked ? "UNLOCKED (\(st.remainingSeconds)s remaining, via \(st.unlockedBy ?? "unknown"))" : "LOCKED")")
        print("  Auth Mode:    \(st.authMode.rawValue)")
        print("  Preferred:    \(st.preferredAuth.rawValue)")
        print("  TTL Window:   \(st.ttlSeconds)s (hardware max: \(SEGPGConfig.maxHardwareTTLSeconds)s)")
        print("  Passkey:      \(st.passkeyRegistered ? "registered (\(config.passkey?.label ?? ""))" : "not registered")")
        print("  Key ID:       \(st.keyID)")
        print("  Fingerprint:  \(st.fingerprint)")
        print("  User ID:      \(config.userID)")
    } else {
        print("se-gpg status:")
        print("  Agent:        stopped (will auto-start on next git commit or unlock)")
        print("  Session:      LOCKED")
        print("  Auth Mode:    \(config.authMode.rawValue)")
        print("  Preferred:    \(config.preferredAuth.rawValue)")
        print("  TTL Window:   \(config.ttlSeconds)s (hardware max: \(SEGPGConfig.maxHardwareTTLSeconds)s)")
        print("  Passkey:      \(config.passkey != nil ? "registered (\(config.passkey?.label ?? ""))" : "not registered")")
        print("  Key ID:       \(config.keyID)")
        print("  Fingerprint:  \(config.fingerprint)")
        print("  User ID:      \(config.userID)")
    }
}

func cmdUnlock(store: ConfigStore, args: [String]) throws {
    _ = try store.loadConfig()
    var method: AgentAuthRequestMethod = .auto
    for arg in args {
        switch arg {
        case "--touchid": method = .touchid
        case "--passkey": method = .passkey
        default: throw CLIError.invalidArgument("Unknown option for unlock: \(arg)")
        }
    }
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    let resp = try client.send(AgentRequest(action: .unlock, authMethod: method))
    guard resp.ok, let st = resp.status else {
        throw AgentClientError.agentError(resp.error ?? "Unlock failed")
    }
    print("Unlocked se-gpg signing session via \(st.unlockedBy ?? method.rawValue) (valid for \(st.remainingSeconds)s).")
}

func cmdLock(store: ConfigStore) throws {
    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    if !client.isRunning() {
        print("se-gpg agent is not running (already locked).")
        return
    }
    let resp = try client.send(AgentRequest(action: .lock), autoStart: false)
    guard resp.ok else {
        throw AgentClientError.agentError(resp.error ?? "Lock failed")
    }
    print("Locked se-gpg signing session. Next commit will require re-activation.")
}

func cmdExportPublic(store: ConfigStore) throws {
    let armored = try store.loadPublicKeyArmor()
    print(armored, terminator: "")
}

func cmdPasskey(store: ConfigStore, args: [String]) throws {
    guard let sub = args.first else {
        throw CLIError.invalidArgument("Usage: se-gpg passkey <register|auth|remove>")
    }
    var config = try store.loadConfig()

    switch sub {
    case "register":
        var label = Host.current().localizedName ?? "Mac Passkey"
        var i = 1
        while i < args.count {
            if args[i] == "--label", i + 1 < args.count {
                i += 1
                label = args[i]
            }
            i += 1
        }
        let cred = try WebAuthnLocalServer.runRegistration(
            userName: config.userID,
            displayName: config.userID,
            label: label
        )
        config.passkey = cred
        try store.saveConfig(config)
        print("Registered Passkey '\(cred.label)' (credential ID: \(cred.credentialIDBase64URL)).")
        if config.authMode == .touchid {
            print("Note: Key is in strict `touchid` hardware mode; `--passkey` will verify Passkey + Touch ID (2FA).")
            print("To allow standalone Passkey unlock without Touch ID, initialize with `--auth-mode hybrid`.")
        }

    case "auth":
        guard var cred = config.passkey else {
            throw WebAuthnError.noPasskeyRegistered
        }
        let newCount = try WebAuthnLocalServer.runAuthentication(
            credential: cred,
            reason: "Test Passkey verification for se-gpg (\(config.keyID))"
        )
        cred.signCount = newCount
        config.passkey = cred
        try store.saveConfig(config)
        print("Passkey verified successfully! (signCount=\(newCount))")

    case "remove":
        config.passkey = nil
        if config.preferredAuth == .passkey {
            config.preferredAuth = .touchid
        }
        try store.saveConfig(config)
        print("Removed registered Passkey.")

    default:
        throw CLIError.invalidArgument("Unknown passkey subcommand: \(sub)")
    }
}

func cmdConfig(store: ConfigStore, args: [String]) throws {
    var config = try store.loadConfig()
    if args.isEmpty {
        print("ttlSeconds    = \(config.ttlSeconds) (max: \(SEGPGConfig.maxHardwareTTLSeconds))")
        print("authMode      = \(config.authMode.rawValue)")
        print("preferredAuth = \(config.preferredAuth.rawValue)")
        return
    }

    var i = 0
    while i < args.count {
        switch args[i] {
        case "--ttl":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--ttl") }
            guard let v = Int(args[i]), v >= 1 else {
                throw CLIError.invalidArgument("--ttl must be between 1 and 300")
            }
            if v > SEGPGConfig.maxHardwareTTLSeconds {
                stderrPrint("[se-gpg] Note: TTL capped at hardware maximum \(SEGPGConfig.maxHardwareTTLSeconds)s (5 minutes).")
            }
            config.ttlSeconds = SEGPGConfig.clampTTL(v)
        case "--prefer-auth":
            i += 1; guard i < args.count else { throw CLIError.missingValue("--prefer-auth") }
            guard let p = PreferredAuth(rawValue: args[i].lowercased()) else {
                throw CLIError.invalidArgument("--prefer-auth must be `touchid` or `passkey`")
            }
            if p == .passkey && config.passkey == nil {
                throw WebAuthnError.noPasskeyRegistered
            }
            config.preferredAuth = p
        default:
            throw CLIError.invalidArgument("Unknown option for config: \(args[i])")
        }
        i += 1
    }

    try store.saveConfig(config)
    print("Updated se-gpg config: ttlSeconds=\(config.ttlSeconds), preferredAuth=\(config.preferredAuth.rawValue)")
}

func cmdSetupGit(store: ConfigStore, args: [String]) throws {
    let config = try store.loadConfig()
    let scope = args.contains("--local") ? "--local" : "--global"
    let binPath = resolveInstalledExecutablePath()

    let settings: [(String, String)] = [
        ("gpg.format", "openpgp"),
        ("gpg.program", binPath),
        ("user.signingkey", config.keyID),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true")
    ]
    for (k, v) in settings {
        let (code, _, err) = runProcessCapture("/usr/bin/git", args: ["config", scope, k, v])
        if code != 0 {
            throw CLIError.commandFailed("git config \(scope) \(k) \(v) failed: \(err)")
        }
    }
    print("Configured git (\(scope)):")
    for (k, v) in settings {
        print("  \(k) = \(v)")
    }
}

func cmdAgent(store: ConfigStore, args: [String]) throws {
    if args.contains("--stop") {
        let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
        if !client.isRunning() {
            print("se-gpg agent is not running.")
            return
        }
        _ = try client.send(AgentRequest(action: .shutdown), autoStart: false)
        print("Stopped se-gpg agent.")
        return
    }

    var tcpPort: UInt16? = nil
    if let envPort = ProcessInfo.processInfo.environment["SE_GPG_TCP_PORT"], let parsed = UInt16(envPort) {
        tcpPort = parsed
    }
    var i = 0
    while i < args.count {
        if args[i] == "--tcp-port", i + 1 < args.count {
            i += 1
            guard let parsed = UInt16(args[i]) else {
                throw CLIError.invalidArgument("--tcp-port must be a valid TCP port (1..65535)")
            }
            tcpPort = parsed
        }
        i += 1
    }

    let session = AgentSession(store: store)
    let server = AgentServer(store: store, session: session, tcpPort: tcpPort)

    // Register SIGINT / SIGTERM handlers for clean socket cleanup
    let stopQueue = DispatchQueue(label: "com.yongjhih.se-gpg.signals")
    let sigInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: stopQueue)
    sigInt.setEventHandler { server.stop() }
    sigInt.resume()
    signal(SIGINT, SIG_IGN)

    let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: stopQueue)
    sigTerm.setEventHandler { server.stop() }
    sigTerm.resume()
    signal(SIGTERM, SIG_IGN)

    try server.start()
}

// MARK: - Git `gpg.program` Compatible Mode

func cmdGPGCompat(store: ConfigStore, args: [String]) throws {
    let parsed = GPGCLIParser.parse(args)

    // Always delegate verification and non-signing operations to real gpg
    guard parsed.isGitSignOperation else {
        execRealGPG(store: store, args: args)
    }

    let config: SEGPGConfig
    do {
        config = try store.loadConfig()
    } catch {
        // Not initialized -> delegate to real gpg if available
        execRealGPG(store: store, args: args)
    }

    // If caller explicitly specified a DIFFERENT gpg key ID, delegate to real gpg
    if !GPGCLIParser.keyMatches(requested: parsed.localUser, config: config) {
        execRealGPG(store: store, args: args)
    }

    let inputData: Data
    if let fileArg = parsed.positionalArgs.first, fileArg != "-" {
        inputData = try Data(contentsOf: URL(fileURLWithPath: fileArg))
    } else {
        inputData = FileHandle.standardInput.readDataToEndOfFile()
    }

    let material = try config.publicKeyMaterial()
    let timestamp = UInt32(Date().timeIntervalSince1970)
    let prepared = OpenPGP.prepareDetachedSignature(
        material: material,
        document: inputData,
        timestamp: timestamp
    )

    if let statusFD = parsed.statusFD {
        writeToFD(statusFD, "[GNUPG:] BEGIN_SIGNING H8\n")
    }

    let client = AgentClient(store: store, executablePath: resolveInstalledExecutablePath())
    let resp = try client.send(AgentRequest(
        action: .sign,
        payloadBase64: prepared.hashInput.base64EncodedString(),
        authMethod: .auto,
        reason: "Sign git commit/tag with Secure Enclave GPG key \(config.keyID)"
    ))

    guard resp.ok,
          let sigB64 = resp.signatureBase64,
          let rawSig = Data(base64Encoded: sigB64) else {
        throw AgentClientError.agentError(resp.error ?? "Agent failed to sign")
    }

    let (packetBytes, armored) = try OpenPGP.completeDetachedSignature(
        prepared: prepared,
        rawSignature: rawSig
    )

    let outputBytes = parsed.isArmor ? Data(armored.utf8) : packetBytes
    if let outFile = parsed.outputFile, outFile != "-" {
        try outputBytes.write(to: URL(fileURLWithPath: outFile))
    } else {
        FileHandle.standardOutput.write(outputBytes)
    }

    if let statusFD = parsed.statusFD {
        // RFC / GnuPG DETAILS: SIG_CREATED <type> <pk_algo> <hash_algo> <class> <timestamp> <keyfpr>
        // D = detached, 19 = ECDSA, 8 = SHA-256, 00 = binary document
        writeToFD(statusFD, "[GNUPG:] SIG_CREATED D 19 8 00 \(timestamp) \(config.fingerprint)\n")
    }
}

enum CLIError: Error, LocalizedError {
    case missingValue(String)
    case invalidArgument(String)
    case commandFailed(String)

    var errorDescription: String? {
        switch self {
        case .missingValue(let opt): return "Missing value for option \(opt)"
        case .invalidArgument(let msg): return msg
        case .commandFailed(let msg): return msg
        }
    }
}

// MARK: - Main Entrypoint

let rawArgs = Array(CommandLine.arguments.dropFirst())
let store = ConfigStore()

do {
    if rawArgs.isEmpty {
        printUsage()
        exit(0)
    }

    let first = rawArgs[0]
    let rest = Array(rawArgs.dropFirst())

    if first == "-h" || first == "--help" || first == "help" {
        printUsage()
        exit(0)
    }
    if first == "--version" || first == "version" {
        // Note: if Git ever checks `gpg --version`, only respond to single `--version`
        print("se-gpg \(appVersion) (OpenPGP P-256 / Apple Secure Enclave)")
        exit(0)
    }

    if knownSubcommands.contains(first) {
        switch first {
        case "init":
            try cmdInit(store: store, args: rest)
        case "status":
            try cmdStatus(store: store)
        case "unlock":
            try cmdUnlock(store: store, args: rest)
        case "lock":
            try cmdLock(store: store)
        case "export-public":
            try cmdExportPublic(store: store)
        case "passkey":
            try cmdPasskey(store: store, args: rest)
        case "config":
            try cmdConfig(store: store, args: rest)
        case "setup-git":
            try cmdSetupGit(store: store, args: rest)
        case "agent":
            try cmdAgent(store: store, args: rest)
        default:
            printUsage()
        }
    } else if first.hasPrefix("-") {
        try cmdGPGCompat(store: store, args: rawArgs)
    } else {
        stderrPrint("se-gpg: unknown command '\(first)'. Run `se-gpg help` for usage.")
        exit(2)
    }
} catch {
    stderrPrint("se-gpg error: \(error.localizedDescription)")
    exit(1)
}
