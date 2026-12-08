// LicenseGate.swift — StikDebug key lock screen + gate.
// The app content is only built after the first correct key, and the lock screen
// comes back on top every time the app goes to the background.

import SwiftUI
import UIKit

struct LicenseGate<Content: View>: View {
    @ViewBuilder var content: () -> Content
    @Environment(\.scenePhase) private var scenePhase
    @State private var unlocked = false
    @State private var everUnlocked = false
    @State private var hidden = false   // cover the screen in the app switcher

    var body: some View {
        ZStack {
            if everUnlocked { content() }
            if !unlocked {
                KeyLockView { unlocked = true; everUnlocked = true; LicenseManager.sessionUnlocked = true }
                    .transition(.opacity)
                    .zIndex(1)
            } else if hidden {
                Color.black.ignoresSafeArea().zIndex(1)
            }
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .background: unlocked = false; hidden = false; LicenseManager.sessionUnlocked = false
            case .inactive: hidden = true
            case .active: hidden = false
            @unknown default: break
            }
        }
    }
}

struct KeyLockView: View {
    var onUnlock: () -> Void
    @State private var key = ""
    @State private var err = ""
    @State private var busy = false
    @State private var copied = false
    @FocusState private var focused: Bool

    private let accent = Color(red: 0.35, green: 0.56, blue: 1.0)

    var body: some View {
        ZStack {
            Color(red: 0.05, green: 0.06, blue: 0.09).ignoresSafeArea()
            ScrollView {
                VStack(spacing: 18) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 56)).foregroundStyle(accent)
                        .padding(.top, 40)
                    Text("StikDebug Locked").font(.system(size: 28, weight: .bold)).foregroundStyle(.white)
                    Text("Enter your key to open the app")
                        .font(.subheadline).foregroundStyle(.gray)

                    VStack(alignment: .leading, spacing: 10) {
                        Label("DEVICE ID", systemImage: "iphone")
                            .font(.caption.weight(.semibold)).foregroundStyle(.gray)
                        Text(LicenseManager.deviceID())
                            .font(.system(.title3, design: .monospaced).bold())
                            .foregroundStyle(.white).minimumScaleFactor(0.5).lineLimit(1)
                        Button {
                            UIPasteboard.general.string = LicenseManager.deviceID()
                            copied = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                        } label: {
                            Label(copied ? "Copied!" : "Copy Device ID",
                                  systemImage: copied ? "checkmark" : "square.on.square")
                                .frame(maxWidth: .infinity).padding(.vertical, 4)
                        }
                        .buttonStyle(.borderedProminent).tint(.white.opacity(0.14))
                    }
                    .padding(18)
                    .background(RoundedRectangle(cornerRadius: 18).fill(.white.opacity(0.07)))

                    VStack(alignment: .leading, spacing: 10) {
                        Label("KEY", systemImage: "key.fill")
                            .font(.caption.weight(.semibold)).foregroundStyle(.gray)
                        SecureField("Paste your key", text: $key)
                            .font(.system(.footnote, design: .monospaced))
                            .foregroundStyle(.white)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .focused($focused)
                            .submitLabel(.go)
                            .onSubmit(unlock)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: 12).fill(.white.opacity(0.09)))
                        Button { key = UIPasteboard.general.string ?? key } label: {
                            Label("Paste from Clipboard", systemImage: "doc.on.clipboard")
                                .frame(maxWidth: .infinity).padding(.vertical, 4)
                        }
                        .buttonStyle(.borderedProminent).tint(.white.opacity(0.14))
                    }
                    .padding(18)
                    .background(RoundedRectangle(cornerRadius: 18).fill(.white.opacity(0.07)))

                    Button(action: unlock) {
                        HStack {
                            if busy { ProgressView().tint(.white) } else { Image(systemName: "lock.open.fill") }
                            Text(busy ? "Checking…" : "Unlock")
                        }
                        .font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent).tint(accent).controlSize(.large)
                    .disabled(busy || key.isEmpty)

                    if !err.isEmpty {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote.weight(.medium)).foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                    }
                }
                .padding(.horizontal, 22)
            }
        }
    }

    private func unlock() {
        guard !busy, !key.isEmpty else { return }
        err = ""; busy = true; focused = false
        let entered = key
        Task {
            let result = await LicenseManager.unlock(with: entered)
            busy = false
            switch result {
            case .active:
                // Don't leave the key lying in the clipboard for someone else to paste.
                if UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines)
                    == entered.trimmingCharacters(in: .whitespacesAndNewlines) {
                    UIPasteboard.general.string = ""
                }
                key = ""
                onUnlock()
            case .revoked: err = "This key has been revoked by the admin."
            case .expired: err = "Access expired. Renew with the admin, then try again."
            case .offlineGraceExpired: err = "Go online once to verify your key."
            default: err = "Wrong key, or this key is not for this device."
            }
        }
    }
}
