import Foundation

public struct ParsedGPGInvocation: Equatable, Sendable {
    public var isSign: Bool = false
    public var isDetachSign: Bool = false
    public var isArmor: Bool = false
    public var isVerify: Bool = false
    public var statusFD: Int32? = nil
    public var localUser: String? = nil
    public var outputFile: String? = nil
    public var positionalArgs: [String] = []

    public var isGitSignOperation: Bool {
        (isSign || isDetachSign) && !isVerify
    }

    public init() {}
}

public enum GPGCLIParser {
    /// Parses gpg-style CLI arguments passed by `git` (e.g. `--status-fd=2 -bsau KEYID`).
    public static func parse(_ args: [String]) -> ParsedGPGInvocation {
        var result = ParsedGPGInvocation()
        var i = 0
        var endOfFlags = false

        while i < args.count {
            let arg = args[i]
            if endOfFlags {
                result.positionalArgs.append(arg)
                i += 1
                continue
            }
            if arg == "--" {
                endOfFlags = true
                i += 1
                continue
            }
            if arg == "-" {
                result.positionalArgs.append(arg)
                i += 1
                continue
            }

            if arg.hasPrefix("--") {
                if arg == "--sign" {
                    result.isSign = true
                } else if arg == "--detach-sign" {
                    result.isDetachSign = true
                } else if arg == "--armor" {
                    result.isArmor = true
                } else if arg == "--verify" {
                    result.isVerify = true
                } else if arg.hasPrefix("--status-fd=") {
                    let val = String(arg.dropFirst("--status-fd=".count))
                    result.statusFD = Int32(val)
                } else if arg == "--status-fd", i + 1 < args.count {
                    i += 1
                    result.statusFD = Int32(args[i])
                } else if arg.hasPrefix("--local-user=") {
                    result.localUser = String(arg.dropFirst("--local-user=".count))
                } else if arg == "--local-user", i + 1 < args.count {
                    i += 1
                    result.localUser = args[i]
                } else if arg.hasPrefix("--output=") {
                    result.outputFile = String(arg.dropFirst("--output=".count))
                } else if arg == "--output", i + 1 < args.count {
                    i += 1
                    result.outputFile = args[i]
                }
                i += 1
                continue
            }

            if arg.hasPrefix("-"), arg.count > 1 {
                let chars = Array(arg.dropFirst())
                var j = 0
                while j < chars.count {
                    let c = chars[j]
                    switch c {
                    case "s":
                        result.isSign = true
                    case "b":
                        result.isDetachSign = true
                    case "a":
                        result.isArmor = true
                    case "v":
                        break
                    case "u":
                        if j + 1 < chars.count {
                            result.localUser = String(chars[(j + 1)...])
                            j = chars.count
                            continue
                        } else if i + 1 < args.count {
                            i += 1
                            result.localUser = args[i]
                        }
                    case "o":
                        if j + 1 < chars.count {
                            result.outputFile = String(chars[(j + 1)...])
                            j = chars.count
                            continue
                        } else if i + 1 < args.count {
                            i += 1
                            result.outputFile = args[i]
                        }
                    default:
                        break
                    }
                    j += 1
                }
                i += 1
                continue
            }

            result.positionalArgs.append(arg)
            i += 1
        }

        return result
    }

    /// Checks whether a requested `-u` / `--local-user` key identifier matches our configured key.
    public static func keyMatches(requested: String?, config: SEGPGConfig) -> Bool {
        guard let raw = requested?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return true
        }
        var cleaned = raw
        if cleaned.hasSuffix("!") {
            cleaned.removeLast()
        }
        if cleaned.lowercased().hasPrefix("0x") {
            cleaned = String(cleaned.dropFirst(2))
        }
        let upper = cleaned.uppercased()
        let fp = config.fingerprint.uppercased()
        let kid = config.keyID.uppercased()

        if upper == fp || upper == kid {
            return true
        }
        if upper.count >= 8 && fp.hasSuffix(upper) {
            return true
        }
        if raw == config.userID || config.userID.localizedCaseInsensitiveContains(raw) {
            return true
        }
        return false
    }
}
