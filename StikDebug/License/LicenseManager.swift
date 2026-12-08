// LicenseManager.swift — StikDebug key lock (Horde key system).
// Same scheme as ~/LocSetter/app/LicenseManager.swift:
//   - Device ID = "LS-" + first 8 bytes of SHA256(identifierForVendor), hex grouped.
//   - Key = base64 DER ECDSA P-256 signature over the Device ID (admin_private.pem).
//   - Server https://horde-license.onrender.com : POST /v1/check -> active/expired/revoked/unknown.
// Difference from Horde: the key is NOT remembered for auto-unlock. The app asks for
// it on every launch and every time it comes back from the background, so someone
// who knows the phone passcode still cannot open StikDebug.

import Foundation
import CryptoKit
import UIKit

enum LicenseState: Equatable {
    case active
    case needsKey
    case invalidKey
    case revoked
    case expired
    case offlineGraceExpired
}

enum LicenseManager {

    /// True only while the lock screen has been passed and the app has not gone to the background.
    /// Shortcuts intents check this so they can't be used to bypass the lock.
    nonisolated(unsafe) static var sessionUnlocked = false

    struct LockedError: LocalizedError {
        var errorDescription: String? { "StikDebug is locked. Open the app and enter your key first." }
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
    /// Offline window when the server has never given an expiry for this device.
    static let offlineGraceSeconds: TimeInterval = 3 * 24 * 3600

    private static let dLastOK = "sd_lic_last_ok"
    private static let dExpires = "sd_lic_expires"   // cached server expiry (epoch); 0 = none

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

    // MARK: Server check -> (status, expires); status nil = offline/unreachable
    static func serverStatus(key: String) async -> (String?, Double?) {
        guard let url = URL(string: serverURL + "/v1/check") else { return (nil, nil) }
        var req = URLRequest(url: url, timeoutInterval: 8)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["device_id": deviceID(), "key": key])
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let status = obj["status"] as? String
        else { return (nil, nil) }
        return (status, obj["expires"] as? Double)
    }

    private static func cacheOK(_ expires: Double?) {
        UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: dLastOK)
        if let expires { UserDefaults.standard.set(expires, forKey: dExpires) }
    }

    /// Called every time the user types the key on the lock screen.
    static func unlock(with key: String) async -> LicenseState {
        guard verifyKeyLocally(key) else { return .invalidKey }
        let (status, expires) = await serverStatus(key: key)
        switch status {
        case "revoked": return .revoked
        case "expired": return .expired
        case "active", "unknown":
            cacheOK(expires); return .active
        default: // offline: honor cached subscription window, else short grace
            let now = Date().timeIntervalSince1970
            let cachedExp = UserDefaults.standard.double(forKey: dExpires)
            if cachedExp > 0 { return now < cachedExp ? .active : .expired }
            let last = UserDefaults.standard.double(forKey: dLastOK)
            if last == 0 { return .active }   // very first unlock while offline: allow, confirm later
            return now - last < offlineGraceSeconds ? .active : .offlineGraceExpired
        }
    }
}
