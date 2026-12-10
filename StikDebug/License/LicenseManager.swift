// LicenseManager.swift — StikDebug key lock (Horde key system).
// Same scheme as ~/LocSetter/app/LicenseManager.swift:
//   - Device ID = "LS-" + first 8 bytes of SHA256(identifierForVendor), hex grouped.
//   - Key = base64 DER ECDSA P-256 signature over the Device ID (admin_private.pem).
//   - Server https://horde-license.onrender.com : POST /v1/check -> active/expired/revoked/unknown.
// Difference from Horde: the key is NOT remembered for auto-unlock. The app asks for
// it on every launch, and when it comes back after being in the background longer
// than the time chosen in Settings (15 minutes by default).

import Foundation
import CryptoKit
import UIKit

enum LicenseState: Equatable {
    case active
    case needsKey
    case invalidKey
    case revoked
    case expired
    case notRegistered
    case serverUnreachable
}

enum LicenseManager {

    static let relockMinutesKey = "sd_relock_minutes"
    static let defaultRelockMinutes = 15

    private static let sessionLock = NSLock()
    nonisolated(unsafe) private static var passedLockScreen = false
    // ContinuousClock also counts while the phone sleeps and ignores changes to the date.
    nonisolated(unsafe) private static var backgroundedAt: ContinuousClock.Instant?

    /// True after the right key was entered, until the app has been in the background too long.
    /// Shortcuts intents check this so they can't be used to bypass the lock.
    static var sessionUnlocked: Bool {
        sessionLock.withLock {
            guard passedLockScreen else { return false }
            guard let backgroundedAt else { return true }
            let minutes = UserDefaults.standard.object(forKey: relockMinutesKey) as? Int ?? defaultRelockMinutes
            return backgroundedAt.duration(to: .now) < .seconds(minutes * 60)
        }
    }

    static func setSessionUnlocked(_ unlocked: Bool) {
        sessionLock.withLock { passedLockScreen = unlocked }
    }

    static func didEnterBackground() {
        sessionLock.withLock { backgroundedAt = .now }
    }

    /// Call when the app is coming back. Returns false if the key is needed again.
    static func resumeSession() -> Bool {
        let stillUnlocked = sessionUnlocked
        sessionLock.withLock { passedLockScreen = stillUnlocked; backgroundedAt = nil }
        return stillUnlocked
    }

    struct LockedError: LocalizedError {
        var errorDescription: String? { "Chocker is locked. Open the app and enter your key first." }
    }

    // MARK: Config (same public key + server as Horde)
    static let publicKeyX963: [UInt8] = [
        0x04, 0x3a, 0xdf, 0xa6, 0x67, 0xfc, 0xc6, 0x80, 0x02, 0x78, 0x63, 0x2b,
        0xcf, 0xe9, 0x3b, 0x63, 0x47, 0x7d, 0x88, 0x26, 0xe0, 0x4a, 0x02, 0xd5,
        0x67, 0x62, 0x04, 0x0b, 0x7b, 0xe8, 0xf1, 0x94, 0xfd, 0xfd, 0xeb, 0x67,
        0x55, 0x78, 0x52, 0x52, 0xef, 0x65, 0x28, 0x38, 0x13, 0xc0, 0x3f, 0x9d,
        0x21, 0xac, 0x8a, 0xd1, 0xa3, 0xa4, 0xda, 0xce, 0xb8, 0x02, 0x29, 0xde,
        0xd2, 0x6d, 0xe7, 0x42, 0x53,
    ]
    static let serverURL = "https://horde-license.onrender.com"
    /// The free Render server sleeps when idle and can take about 50 s to wake up.
    static let serverTimeout: TimeInterval = 75

    // MARK: Device ID (matches keygen.sh / licadmin.sh)
    static func deviceID() -> String {
        let uuid = UIDevice.current.identifierForVendor?.uuidString ?? "unknown"
        let bytes = Array(SHA256.hash(data: Data(uuid.utf8)).prefix(8))
        var out = "LS-"
        for (i, b) in bytes.enumerated() {
            out += String(format: "%02X", b)
            if i % 2 == 1 && i < 7 { out += "-" }
        }
        return out
    }

    // MARK: Offline crypto check (device binding)
    static func verifyKeyLocally(_ key: String) -> Bool {
        let clean = key.components(separatedBy: .whitespacesAndNewlines).joined()
        guard let sig = Data(base64Encoded: clean),
              let pub = try? P256.Signing.PublicKey(x963Representation: Data(publicKeyX963)),
              let der = try? P256.Signing.ECDSASignature(derRepresentation: sig)
        else { return false }
        return pub.isValidSignature(der, for: Data(deviceID().utf8))
    }

    // MARK: Server check. The server decides: only "active" opens the app.
    // There is deliberately no offline unlock, otherwise airplane mode would bypass a revoke.
    static func serverState() async -> LicenseState {
        guard let url = URL(string: serverURL + "/v1/check") else { return .serverUnreachable }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: serverTimeout)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["device_id": deviceID()])
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              (resp as? HTTPURLResponse)?.statusCode == 200,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let status = obj["status"] as? String
        else { return .serverUnreachable }
        switch status {
        case "active": return .active
        case "revoked": return .revoked
        case "expired": return .expired
        case "unknown": return .notRegistered
        default: return .serverUnreachable
        }
    }

    /// Called every time the user enters the key on the lock screen.
    static func unlock(with key: String) async -> LicenseState {
        guard verifyKeyLocally(key) else { return .invalidKey }
        return await serverState()
    }
}
