import Foundation
import CryptoKit

public enum OpenPGPError: Error, LocalizedError {
    case invalidPublicKeyLength(Int)
    case invalidPublicKeyPrefix(UInt8)
    case invalidRawSignatureLength(Int)
    case packetTooLarge(Int)
    case emptyUserID

    public var errorDescription: String? {
        switch self {
        case .invalidPublicKeyLength(let n):
            return "Invalid P-256 x963 public key length: \(n) (expected 65)"
        case .invalidPublicKeyPrefix(let b):
            return String(format: "Invalid P-256 uncompressed point prefix: 0x%02X (expected 0x04)", b)
        case .invalidRawSignatureLength(let n):
            return "Invalid raw ECDSA P-256 signature length: \(n) (expected 64)"
        case .packetTooLarge(let n):
            return "OpenPGP packet body too large: \(n)"
        case .emptyUserID:
            return "OpenPGP User ID must not be empty"
        }
    }
}

/// Pure-Swift RFC 4880 + RFC 6637 OpenPGP v4 encoder for ECDSA over NIST P-256.
public enum OpenPGP {
    /// RFC 6637 §11 OID for NIST P-256 (1.2.840.10045.3.1.7)
    public static let nistP256OID: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]

    public static let pubKeyAlgoECDSA: UInt8 = 19 // RFC 6637
    public static let hashAlgoSHA256: UInt8 = 8   // RFC 4880

    public struct PublicKeyMaterial: Sendable, Equatable {
        public let creationTime: UInt32
        /// 65-byte uncompressed x963 representation (0x04 || X(32) || Y(32))
        public let publicKeyX963: Data

        public init(creationTime: UInt32, publicKeyX963: Data) throws {
            guard publicKeyX963.count == 65 else {
                throw OpenPGPError.invalidPublicKeyLength(publicKeyX963.count)
            }
            guard publicKeyX963[publicKeyX963.startIndex] == 0x04 else {
                throw OpenPGPError.invalidPublicKeyPrefix(publicKeyX963[publicKeyX963.startIndex])
            }
            self.creationTime = creationTime
            self.publicKeyX963 = publicKeyX963
        }

        /// Body of Tag 6 (Public-Key Packet), RFC 4880 §5.5.2 + RFC 6637 §9
        public func publicKeyPacketBody() -> Data {
            var body = Data()
            body.append(0x04) // Version 4
            body.append(bigEndian: creationTime)
            body.append(OpenPGP.pubKeyAlgoECDSA)
            body.append(UInt8(OpenPGP.nistP256OID.count))
            body.append(contentsOf: OpenPGP.nistP256OID)
            body.append(OpenPGP.encodeMPI(publicKeyX963))
            return body
        }

        /// V4 Fingerprint = SHA1(0x99 || len16 || publicKeyPacketBody)
        public func fingerprint() -> Data {
            let body = publicKeyPacketBody()
            var input = Data()
            input.append(0x99)
            input.append(bigEndian: UInt16(body.count))
            input.append(body)
            return Data(Insecure.SHA1.hash(data: input))
        }

        public func fingerprintHex() -> String {
            fingerprint().map { String(format: "%02X", $0) }.joined()
        }

        /// Lower 8 bytes of V4 fingerprint
        public func keyID() -> Data {
            let fp = fingerprint()
            return fp.suffix(8)
        }

        public func keyIDHex() -> String {
            keyID().map { String(format: "%02X", $0) }.joined()
        }
    }

    // MARK: - Primitives

    /// Encodes a big-endian unsigned integer as an OpenPGP MPI (RFC 4880 §3.2).
    public static func encodeMPI(_ bytes: Data) -> Data {
        let trimmed = bytes.drop(while: { $0 == 0 })
        guard let first = trimmed.first else {
            return Data([0x00, 0x00])
        }
        let leadingBits = 8 - first.leadingZeroBitCount
        let totalBits = UInt16((trimmed.count - 1) * 8 + leadingBits)
        var out = Data(capacity: 2 + trimmed.count)
        out.append(bigEndian: totalBits)
        out.append(contentsOf: trimmed)
        return out
    }

    /// Encodes an OpenPGP packet using New Format header (RFC 4880 §4.2.2).
    public static func encodePacket(tag: UInt8, body: Data) throws -> Data {
        var out = Data()
        out.append(0xC0 | (tag & 0x3F))
        let len = body.count
        if len < 192 {
            out.append(UInt8(len))
        } else if len < 8384 {
            let adjusted = len - 192
            out.append(UInt8((adjusted >> 8) + 192))
            out.append(UInt8(adjusted & 0xFF))
        } else if len <= Int(UInt32.max) {
            out.append(0xFF)
            out.append(bigEndian: UInt32(len))
        } else {
            throw OpenPGPError.packetTooLarge(len)
        }
        out.append(body)
        return out
    }

    /// Encodes a signature subpacket (RFC 4880 §5.2.3.1).
    public static func encodeSubpacket(type: UInt8, payload: Data) -> Data {
        let length = 1 + payload.count
        var out = Data()
        if length < 192 {
            out.append(UInt8(length))
        } else if length < 16320 {
            let adjusted = length - 192
            out.append(UInt8((adjusted >> 8) + 192))
            out.append(UInt8(adjusted & 0xFF))
        } else {
            out.append(0xFF)
            out.append(bigEndian: UInt32(length))
        }
        out.append(type)
        out.append(payload)
        return out
    }

    /// RFC 4880 §6.1 CRC-24 checksum.
    public static func crc24(_ data: Data) -> UInt32 {
        let poly: UInt32 = 0x1864CFB
        var crc: UInt32 = 0xB704CE
        for byte in data {
            crc ^= UInt32(byte) << 16
            for _ in 0..<8 {
                crc <<= 1
                if (crc & 0x1000000) != 0 {
                    crc ^= poly
                }
            }
        }
        return crc & 0xFFFFFF
    }

    /// RFC 4880 §6.2 ASCII Armor.
    public static func asciiArmor(blockType: String, payload: Data) -> String {
        let b64 = payload.base64EncodedString()
        var lines: [String] = []
        lines.append("-----BEGIN \(blockType)-----")
        lines.append("")
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<end]))
            idx = end
        }
        let crc = crc24(payload)
        let crcBytes = Data([
            UInt8((crc >> 16) & 0xFF),
            UInt8((crc >> 8) & 0xFF),
            UInt8(crc & 0xFF)
        ])
        lines.append("=" + crcBytes.base64EncodedString())
        lines.append("-----END \(blockType)-----")
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - Key & Signature Construction

    /// Builds a transferable OpenPGP Public Key Block (Public Key + User ID + Self-Certification).
    /// `signData` receives the exact bytes to be hashed with SHA-256 and signed with ECDSA P-256,
    /// returning a 64-byte raw signature (r || s).
    public static func buildPublicKeyBlock(
        material: PublicKeyMaterial,
        userID: String,
        signData: (Data) throws -> Data
    ) throws -> (packetBytes: Data, armored: String) {
        guard !userID.isEmpty else {
            throw OpenPGPError.emptyUserID
        }
        let pubKeyBody = material.publicKeyPacketBody()
        let userIDBytes = Data(userID.utf8)
        let fp = material.fingerprint()
        let keyID = material.keyID()

        // Hashed subpackets for self-certification
        var hashedSubpackets = Data()
        // Subpacket 33: Issuer Fingerprint (version 4 + 20-byte fp)
        var issuerFPPayload = Data([0x04])
        issuerFPPayload.append(fp)
        hashedSubpackets.append(encodeSubpacket(type: 33, payload: issuerFPPayload))

        // Subpacket 2: Signature Creation Time
        var timePayload = Data()
        timePayload.append(bigEndian: material.creationTime)
        hashedSubpackets.append(encodeSubpacket(type: 2, payload: timePayload))

        // Subpacket 27: Key Flags (0x01 = Certify, 0x02 = Sign)
        hashedSubpackets.append(encodeSubpacket(type: 27, payload: Data([0x03])))

        // Subpacket 21: Preferred Hash Algorithms (SHA-256 = 8, SHA-512 = 10)
        hashedSubpackets.append(encodeSubpacket(type: 21, payload: Data([8, 10])))

        // Subpacket 30: Features (0x01 = Modification Detection)
        hashedSubpackets.append(encodeSubpacket(type: 30, payload: Data([0x01])))

        // Unhashed subpackets: Issuer Key ID (16)
        let unhashedSubpackets = encodeSubpacket(type: 16, payload: keyID)

        // Signature prefix up through hashed subpackets
        var sigPrefix = Data()
        sigPrefix.append(0x04) // v4
        sigPrefix.append(0x13) // Positive certification of User ID and Public-Key
        sigPrefix.append(pubKeyAlgoECDSA)
        sigPrefix.append(hashAlgoSHA256)
        sigPrefix.append(bigEndian: UInt16(hashedSubpackets.count))
        sigPrefix.append(hashedSubpackets)

        // Hash input per RFC 4880 §5.2.4
        var hashInput = Data()
        hashInput.append(0x99)
        hashInput.append(bigEndian: UInt16(pubKeyBody.count))
        hashInput.append(pubKeyBody)
        hashInput.append(0xB4)
        hashInput.append(bigEndian: UInt32(userIDBytes.count))
        hashInput.append(userIDBytes)
        hashInput.append(sigPrefix)
        hashInput.append(0x04)
        hashInput.append(0xFF)
        hashInput.append(bigEndian: UInt32(sigPrefix.count))

        let digestBytes = Data(SHA256.hash(data: hashInput))
        let rawSig = try signData(hashInput)
        let sigPacketBody = try finalizeSignatureBody(
            sigPrefix: sigPrefix,
            unhashedSubpackets: unhashedSubpackets,
            digestBytes: digestBytes,
            rawSignature: rawSig
        )

        var transferable = Data()
        transferable.append(try encodePacket(tag: 6, body: pubKeyBody))
        transferable.append(try encodePacket(tag: 13, body: userIDBytes))
        transferable.append(try encodePacket(tag: 2, body: sigPacketBody))

        let armored = asciiArmor(blockType: "PGP PUBLIC KEY BLOCK", payload: transferable)
        return (transferable, armored)
    }

    /// Computes the hash input, SHA-256 digest bytes, and signature prefix for a detached binary document signature (Git commits/tags).
    public struct PreparedDetachedSignature: Sendable {
        public let hashInput: Data
        public let digestBytes: Data
        public let sigPrefix: Data
        public let unhashedSubpackets: Data
        public let timestamp: UInt32
    }

    public static func prepareDetachedSignature(
        material: PublicKeyMaterial,
        document: Data,
        timestamp: UInt32 = UInt32(Date().timeIntervalSince1970)
    ) -> PreparedDetachedSignature {
        let fp = material.fingerprint()
        let keyID = material.keyID()

        var hashedSubpackets = Data()
        var issuerFPPayload = Data([0x04])
        issuerFPPayload.append(fp)
        hashedSubpackets.append(encodeSubpacket(type: 33, payload: issuerFPPayload))

        var timePayload = Data()
        timePayload.append(bigEndian: timestamp)
        hashedSubpackets.append(encodeSubpacket(type: 2, payload: timePayload))

        let unhashedSubpackets = encodeSubpacket(type: 16, payload: keyID)

        var sigPrefix = Data()
        sigPrefix.append(0x04) // v4
        sigPrefix.append(0x00) // Binary document signature
        sigPrefix.append(pubKeyAlgoECDSA)
        sigPrefix.append(hashAlgoSHA256)
        sigPrefix.append(bigEndian: UInt16(hashedSubpackets.count))
        sigPrefix.append(hashedSubpackets)

        var hashInput = Data(capacity: document.count + sigPrefix.count + 6)
        hashInput.append(document)
        hashInput.append(sigPrefix)
        hashInput.append(0x04)
        hashInput.append(0xFF)
        hashInput.append(bigEndian: UInt32(sigPrefix.count))

        let digestBytes = Data(SHA256.hash(data: hashInput))
        return PreparedDetachedSignature(
            hashInput: hashInput,
            digestBytes: digestBytes,
            sigPrefix: sigPrefix,
            unhashedSubpackets: unhashedSubpackets,
            timestamp: timestamp
        )
    }

    public static func completeDetachedSignature(
        prepared: PreparedDetachedSignature,
        rawSignature: Data
    ) throws -> (packetBytes: Data, armored: String) {
        let sigBody = try finalizeSignatureBody(
            sigPrefix: prepared.sigPrefix,
            unhashedSubpackets: prepared.unhashedSubpackets,
            digestBytes: prepared.digestBytes,
            rawSignature: rawSignature
        )
        let packet = try encodePacket(tag: 2, body: sigBody)
        let armored = asciiArmor(blockType: "PGP SIGNATURE", payload: packet)
        return (packet, armored)
    }

    public static func buildDetachedSignature(
        material: PublicKeyMaterial,
        document: Data,
        timestamp: UInt32 = UInt32(Date().timeIntervalSince1970),
        signData: (Data) throws -> Data
    ) throws -> (packetBytes: Data, armored: String) {
        let prepared = prepareDetachedSignature(material: material, document: document, timestamp: timestamp)
        let rawSig = try signData(prepared.hashInput)
        return try completeDetachedSignature(prepared: prepared, rawSignature: rawSig)
    }

    private static func finalizeSignatureBody(
        sigPrefix: Data,
        unhashedSubpackets: Data,
        digestBytes: Data,
        rawSignature: Data
    ) throws -> Data {
        guard rawSignature.count == 64 else {
            throw OpenPGPError.invalidRawSignatureLength(rawSignature.count)
        }
        let r = rawSignature.prefix(32)
        let s = rawSignature.suffix(32)

        var body = Data()
        body.append(sigPrefix)
        body.append(bigEndian: UInt16(unhashedSubpackets.count))
        body.append(unhashedSubpackets)
        body.append(digestBytes[digestBytes.startIndex])
        body.append(digestBytes[digestBytes.startIndex + 1])
        body.append(encodeMPI(r))
        body.append(encodeMPI(s))
        return body
    }
}

extension Data {
    mutating func append(bigEndian value: UInt16) {
        var be = value.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }

    mutating func append(bigEndian value: UInt32) {
        var be = value.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }
}
