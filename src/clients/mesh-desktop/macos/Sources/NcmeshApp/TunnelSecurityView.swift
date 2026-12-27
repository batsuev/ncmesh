import AppKit
import NcmeshCore
import SwiftUI
import UniformTypeIdentifiers

struct TunnelSecurityView: View {
    @Bindable var store: VpnStore

    @State private var activeBackupSheet: BackupSheetMode? = nil
    @State private var activeHwkeySheet: HwkeySheetMode? = nil
    @State private var hwkeyModeChoice: HardwareKeyMode = .fido2HmacSecret
    @State private var hwkeyChalRespSlot: UInt8 = 2
    @State private var hwkeyLabelInput: String = "primary-key"
    @State private var hwkeyPinInput: String = ""
    @State private var hwkeyUnlockPinInput: String = ""
    @State private var hwkeyPinRequired: Bool = false
    @State private var hwkeyKeepSealed: Bool = false
    @State private var hwkeySheetError: String? = nil
    @State private var pendingImportArmored: String = ""
    @State private var pendingImportFilename: String = ""
    @State private var passphraseInput: String = ""
    @State private var confirmPassphraseInput: String = ""
    @State private var sheetErrorMessage: String? = nil

    private enum HwkeySheetMode: Identifiable {
        case enroll
        case addBackup
        case verify
        case unseal
        case unlockPin

        var id: String {
            switch self {
            case .enroll: return "hwkey-enroll"
            case .addBackup: return "hwkey-add"
            case .verify: return "hwkey-verify"
            case .unseal: return "hwkey-unseal"
            case .unlockPin: return "hwkey-pin"
            }
        }
    }

    private enum BackupSheetMode: Identifiable {
        case exportBackup
        case importBackup

        var id: String {
            switch self {
            case .exportBackup: return "export"
            case .importBackup: return "import"
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.space32) {
            headerSection
            specColumnsSection
            hardwareKeySection
            identityBackupSection
            localAgentMcpSection
            diagnosticsSection
        }
        .onAppear {
            store.refreshHardwareKeyStatus()
        }
        .onChange(of: store.hwkeyPinPromptReason) { _, reason in
            if reason != nil {
                hwkeyPinInput = ""
                hwkeySheetError = reason
                activeHwkeySheet = .unlockPin
            }
        }
        .sheet(item: $activeBackupSheet) { mode in
            backupPassphraseSheet(mode: mode)
        }
        .sheet(item: $activeHwkeySheet) { mode in
            hardwareKeySheet(mode: mode)
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.space16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Tunnel & Security")
                    .font(DS.Typography.sectionTitle)
                    .tracking(-0.45)
                    .foregroundStyle(DS.Colors.primaryText)

                if store.engineMode == .liveLocal {
                    (
                        Text("In-process ")
                            .font(DS.Typography.uiBody)
                        + Text("ncmesh \(store.settings.bundle.versionString)")
                            .font(DS.Typography.uiMono)
                        + Text(" MeshService + ")
                            .font(DS.Typography.uiBody)
                        + Text("vpn-core/settings.rs")
                            .font(DS.Typography.uiMono)
                    )
                    .foregroundStyle(DS.Colors.secondaryText)
                } else {
                    (
                        Text("NEPacketTunnelNetworkSettings")
                            .font(DS.Typography.uiMono)
                        + Text(" + centralized ")
                            .font(DS.Typography.uiBody)
                        + Text("vpn-core/settings.rs")
                            .font(DS.Typography.uiMono)
                    )
                    .foregroundStyle(DS.Colors.secondaryText)
                }
            }

            Spacer(minLength: DS.space12)

            Button("Extension Setup…") {
                store.presentOnboarding(true)
            }
            .buttonStyle(SecondaryActionButtonStyle())
        }
    }

    // MARK: - Two-Column Spec Lists

    private var specColumnsSection: some View {
        HStack(alignment: .top, spacing: DS.space32) {
            // Left: L3 Overlay Tunnel
            VStack(alignment: .leading, spacing: 0) {
                EyebrowLabel("L3 Overlay Tunnel")
                    .padding(.bottom, 10)
                HairlineDivider(subtle: true)

                specRow(label: "Interface", value: store.posture.interfaceModeLabel, isMonospaced: true)
                HairlineDivider(subtle: true)

                if store.engineMode == .liveLocal {
                    specRow(
                        label: "UDP Socket",
                        value: store.localListenAddress.isEmpty ? "Unbound" : store.localListenAddress,
                        isMonospaced: true
                    )
                    HairlineDivider(subtle: true)
                }

                VStack(alignment: .leading, spacing: DS.space8) {
                    HStack(spacing: DS.space16) {
                        Text("Overlay Subnet")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.secondaryText)

                        Spacer(minLength: DS.space8)

                        Text(store.posture.overlaySubnet)
                            .font(DS.Typography.uiMonoMedium)
                            .monospacedDigit()
                            .foregroundStyle(DS.Colors.primaryText)
                            .multilineTextAlignment(.trailing)
                    }

                    if let reason = store.posture.overlayIpv6ShiftReason, !reason.isEmpty {
                        autoShiftNotice(reason: reason, tone: .warn)
                    }
                }
                .padding(.vertical, DS.space12)
                HairlineDivider(subtle: true)

                specRow(label: "Tunnel MTU", value: "\(store.posture.mtuBytes) B (1–2 chunks)", isMonospaced: true)
                HairlineDivider(subtle: true)

                specRow(label: "Transport", value: store.posture.transportSummary, isMonospaced: true)
                HairlineDivider(subtle: true)

                HStack(spacing: DS.space12) {
                    HStack(spacing: 0) {
                        Text("Split DNS (")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text("*.mesh")
                            .font(DS.Typography.uiMono)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text(")")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.primaryText)
                    }
                    Spacer(minLength: DS.space8)
                    Text(store.splitDnsEnabled ? store.posture.dnsServersSummary : "Disabled")
                        .font(DS.Typography.metaMono)
                        .monospacedDigit()
                        .foregroundStyle(DS.Colors.secondaryText)
                        .lineLimit(1)
                    Toggle("Split DNS", isOn: splitDnsBinding)
                        .toggleStyle(.checkbox)
                        .labelsHidden()
                }
                .padding(.vertical, DS.space12)

                HairlineDivider(subtle: true)

                let cgnatLower = store.posture.cgnatSubnet.lowercased()
                let ipv4Unavailable = cgnatLower == "unavailable"
                let ipv4Disabled = cgnatLower == "disabled"
                VStack(alignment: .leading, spacing: DS.space8) {
                    HStack(spacing: DS.space12) {
                        HStack(spacing: 0) {
                            Text("IPv4 Overlay (")
                                .font(DS.Typography.uiBody)
                                .foregroundStyle(DS.Colors.primaryText)
                            Text(store.posture.cgnatSubnet)
                                .font(DS.Typography.uiMono)
                                .foregroundStyle(
                                    ipv4Unavailable
                                        ? DS.Colors.warn
                                        : (ipv4Disabled ? DS.Colors.secondaryText : DS.Colors.primaryText)
                                )
                            Text(")")
                                .font(DS.Typography.uiBody)
                                .foregroundStyle(DS.Colors.primaryText)
                        }
                        Spacer()
                        Toggle("IPv4 Overlay", isOn: cgnatBinding)
                            .toggleStyle(.checkbox)
                            .labelsHidden()
                            .disabled(ipv4Unavailable)
                    }

                    if let reason = store.posture.cgnatIpv4ShiftReason, !reason.isEmpty {
                        autoShiftNotice(reason: reason, tone: .warn)
                    }
                }
                .padding(.vertical, DS.space12)

                HairlineDivider(subtle: true)

                addressSpaceObservabilityBlock
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            // Right: Security Posture
            VStack(alignment: .leading, spacing: 0) {
                EyebrowLabel("Security Posture")
                    .padding(.bottom, 10)
                HairlineDivider(subtle: true)

                specRow(label: "Identity Seed", value: identitySeedPostureLabel, isMonospaced: true)
                HairlineDivider(subtle: true)

                specRow(
                    label: "L3 Anti-Spoof",
                    value: store.posture.antiSpoofPosture,
                    isMonospaced: false,
                    valueColor: DS.Colors.ok
                )
                HairlineDivider(subtle: true)

                specRow(label: "Loop Guard", value: store.posture.loopGuardPosture, isMonospaced: true)
                HairlineDivider(subtle: true)

                specRow(label: "Peer Timeout", value: store.posture.peerTimeoutPosture, isMonospaced: true)
                HairlineDivider(subtle: true)

                specRow(label: "FFI Guard", value: store.posture.ffiGuardPosture, isMonospaced: true)
                HairlineDivider(subtle: true)

                HStack(spacing: DS.space12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Lock Pairing (Paired Only)")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text(
                            store.inboundPairingAllowed
                                ? "Accepting new inbound peer enrollments"
                                : "Rejecting unknown inbound enrollments"
                        )
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    }
                    Spacer(minLength: DS.space8)
                    Toggle("Lock Pairing (Paired Only)", isOn: lockPairingBinding)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                }
                .padding(.vertical, DS.space12)
                HairlineDivider(subtle: true)

                specRow(
                    label: "Revoked Peers",
                    value: "\(store.revokedPeersCount)",
                    isMonospaced: true
                )
                HairlineDivider(subtle: true)

                specRow(
                    label: "Duplicate ID Rejects",
                    value: "\(store.duplicatePeerDetections)",
                    isMonospaced: true
                )
                HairlineDivider(subtle: true)

                HStack(spacing: DS.space12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Community Edge Relays")
                            .font(DS.Typography.uiBody)
                            .foregroundStyle(DS.Colors.primaryText)
                        Text(
                            store.communityRelaysEnabled
                                ? "Discovering and probing verified volunteer edge relays"
                                : "Using only configured operator and custom relays"
                        )
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    }
                    Spacer(minLength: DS.space8)
                    Toggle("Community Edge Relays", isOn: communityRelaysBinding)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                }
                .padding(.vertical, DS.space12)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var addressSpaceObservabilityBlock: some View {
        VStack(alignment: .leading, spacing: 0) {
            EyebrowLabel("Address-Space Auto-Selection")
                .padding(.top, DS.space16)
                .padding(.bottom, 10)
            HairlineDivider(subtle: true)

            specRow(
                label: "Route Probe",
                value: store.posture.addressSpaceProbeSource.isEmpty
                    ? "Host route probe pending"
                    : store.posture.addressSpaceProbeSource,
                isMonospaced: true
            )
            HairlineDivider(subtle: true)

            VStack(alignment: .leading, spacing: DS.space8) {
                HStack(spacing: DS.space16) {
                    Text("Skipped Conflicts")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)

                    Spacer(minLength: DS.space8)

                    if store.posture.addressSpaceConflicts.isEmpty {
                        Text("None — canonical ranges free")
                            .font(DS.Typography.uiBodyMedium)
                            .foregroundStyle(DS.Colors.ok)
                            .multilineTextAlignment(.trailing)
                    } else {
                        SemanticPill(
                            text: "\(store.posture.addressSpaceConflicts.count) skipped",
                            tone: .warn,
                            showDot: true,
                            horizontalPadding: 8,
                            verticalPadding: 2
                        )
                    }
                }

                if !store.posture.addressSpaceConflicts.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(store.posture.addressSpaceConflicts.enumerated()), id: \.offset) { _, conflict in
                            HStack(alignment: .firstTextBaseline, spacing: DS.space8) {
                                StatusDotView(tone: .warn, size: 6)
                                Text(conflict)
                                    .font(DS.Typography.metaMono)
                                    .foregroundStyle(DS.Colors.secondaryText)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .padding(.top, 2)
                }
            }
            .padding(.vertical, DS.space12)
        }
    }

    private func specRow(
        label: String,
        value: String,
        isMonospaced: Bool,
        valueColor: Color = DS.Colors.primaryText
    ) -> some View {
        HStack(spacing: DS.space16) {
            Text(label)
                .font(DS.Typography.uiBody)
                .foregroundStyle(DS.Colors.secondaryText)

            Spacer(minLength: DS.space8)

            Text(value)
                .font(isMonospaced ? DS.Typography.uiMonoMedium : DS.Typography.uiBodyMedium)
                .monospacedDigit()
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
        }
        .padding(.vertical, DS.space12)
    }

    private func autoShiftNotice(reason: String, tone: SemanticTone) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.space8) {
            SemanticPill(
                text: "Auto-shifted",
                tone: tone,
                showDot: true,
                horizontalPadding: 8,
                verticalPadding: 2
            )

            Text(reason)
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Identity Backup & Portability

    private var isKeychainMasterKeyActive: Bool {
        !store.hwkeyStatus.hasEnvelope && store.engineMode == .liveLocal && store.isKeychainSeedProtected
    }

    private var identitySeedPostureLabel: String {
        if store.hwkeyStatus.hasEnvelope {
            if let slot = store.activeHwkeySlotLabel {
                return "Hardware Key (\(slot))"
            }
            return "Hardware Key (Attach-Only)"
        }
        return isKeychainMasterKeyActive
            ? "Keychain Master Key (ThisDeviceOnly)"
            : store.posture.identitySeedPosture
    }

    // MARK: - Hardware Security Key Custody

    private var hardwareKeySection: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            HairlineDivider(subtle: true)
                .padding(.bottom, DS.space4)

            HStack(alignment: .firstTextBaseline, spacing: DS.space12) {
                VStack(alignment: .leading, spacing: 4) {
                    EyebrowLabel("Hardware Security Key Custody")
                    Text("Seal your 32-byte post-quantum seed into .crypto_seed.hwkey using FIDO2 CTAP2 hmac-secret (YubiKey, Nitrokey, SoloKey, Titan, Feitian, Token2) or YubiKey OTP Challenge-Response. Tunnel stops and wipes the session seed the instant the key is unplugged.")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space12)

                SemanticPill(
                    text: store.hwkeyStatus.hasEnvelope
                        ? (store.activeHwkeySlotLabel != nil ? "Unlocked (Attach-Only)" : "Sealed (Locked)")
                        : "Software / Keychain",
                    tone: store.hwkeyStatus.hasEnvelope
                        ? (store.activeHwkeySlotLabel != nil ? .ok : .warn)
                        : .neutral,
                    showDot: true,
                    horizontalPadding: 9,
                    verticalPadding: 3
                )
            }

            if !store.hwkeyStatus.attachedKeys.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .ok, size: 7)
                    Text("Attached USB keys: \(store.hwkeyStatus.attachedKeys.map(\.displayName).joined(separator: ", "))")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .neutral, size: 7)
                    Text("No USB security key detected.")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                }
            }

            if store.hwkeyStatus.hasEnvelope && !store.hwkeyStatus.slots.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(store.hwkeyStatus.slots) { slot in
                        HStack(spacing: DS.space12) {
                            StatusDotView(tone: slot.attached ? .ok : .neutral, size: 7)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: DS.space8) {
                                    Text(slot.label)
                                        .font(DS.Typography.uiBodyMedium)
                                        .foregroundStyle(DS.Colors.primaryText)
                                    Text(slot.id)
                                        .font(DS.Typography.metaMono)
                                        .foregroundStyle(DS.Colors.secondaryText)
                                }
                                Text("\(slot.modeDetailLabel) · \(slot.deviceDisplayName)\(slot.serial.map { " · #\($0)" } ?? "")")
                                    .font(DS.Typography.meta)
                                    .foregroundStyle(DS.Colors.secondaryText)
                            }
                            Spacer(minLength: DS.space8)
                            SemanticPill(
                                text: slot.attached ? "Attached" : "Detached",
                                tone: slot.attached ? .ok : .neutral,
                                showDot: false,
                                horizontalPadding: 8,
                                verticalPadding: 2
                            )
                            Button("Remove") {
                                Task {
                                    do {
                                        try await store.removeHardwareKeySlot(slot.id)
                                    } catch {
                                        store.lastHwkeyError = error.localizedDescription
                                    }
                                }
                            }
                            .buttonStyle(SecondaryActionButtonStyle(compact: true))
                            .disabled(store.hwkeyStatus.slots.count <= 1 || store.isHwkeyOperationInFlight)
                        }
                        .padding(.vertical, 8)
                        HairlineDivider(subtle: true)
                    }
                }
            }

            HStack(spacing: DS.space12) {
                if !store.hwkeyStatus.hasEnvelope {
                    Button("Enroll Hardware Key…") {
                        hwkeyModeChoice = .fido2HmacSecret
                        hwkeyChalRespSlot = 2
                        hwkeyLabelInput = "primary-key"
                        hwkeyPinInput = ""
                        hwkeyPinRequired = false
                        hwkeySheetError = nil
                        activeHwkeySheet = .enroll
                    }
                    .buttonStyle(PrimaryActionButtonStyle())
                    .disabled(store.engineMode == .preview || store.isHwkeyOperationInFlight)
                } else {
                    Button("Add Backup Key…") {
                        hwkeyModeChoice = .fido2HmacSecret
                        hwkeyChalRespSlot = 2
                        hwkeyLabelInput = "backup-key-\(store.hwkeyStatus.slots.count + 1)"
                        hwkeyUnlockPinInput = ""
                        hwkeyPinInput = ""
                        hwkeyPinRequired = false
                        hwkeySheetError = nil
                        activeHwkeySheet = .addBackup
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(store.engineMode == .preview || store.isHwkeyOperationInFlight)

                    Button("Verify Unlock…") {
                        hwkeyPinInput = ""
                        hwkeySheetError = nil
                        activeHwkeySheet = .verify
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(store.engineMode == .preview || store.isHwkeyOperationInFlight)

                    Button("Unseal…") {
                        hwkeyPinInput = ""
                        hwkeyKeepSealed = false
                        hwkeySheetError = nil
                        activeHwkeySheet = .unseal
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(store.engineMode == .preview || store.isHwkeyOperationInFlight)
                }

                Button("Refresh Keys") {
                    store.refreshHardwareKeyStatus()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(store.isHwkeyOperationInFlight)

                if store.isHwkeyOperationInFlight {
                    ProgressView()
                        .controlSize(.small)
                }

                Spacer()
            }

            if let progress = store.hwkeyProgressMessage, !progress.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .primary, size: 7)
                    Text(progress)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.primaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let okMsg = store.lastHwkeyStatusMessage, !okMsg.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .ok, size: 7)
                    Text(okMsg)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let errMsg = store.lastHwkeyError, !errMsg.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .error, size: 7)
                    Text(errMsg)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    @ViewBuilder
    private func hardwareKeySheet(mode: HwkeySheetMode) -> some View {
        VStack(alignment: .leading, spacing: DS.space16) {
            Text(hwkeySheetTitle(mode))
                .font(DS.Typography.sectionTitle)
                .foregroundStyle(DS.Colors.primaryText)

            Text(hwkeySheetSubtitle(mode))
                .font(DS.Typography.meta)
                .foregroundStyle(DS.Colors.secondaryText)
                .fixedSize(horizontal: false, vertical: true)

            if mode == .enroll || mode == .addBackup {
                VStack(alignment: .leading, spacing: DS.space8) {
                    Text("Key Label")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    TextField("primary-key", text: $hwkeyLabelInput)
                        .textFieldStyle(.roundedBorder)
                }

                VStack(alignment: .leading, spacing: DS.space8) {
                    Text("Protocol Standard")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    Picker("Protocol", selection: $hwkeyModeChoice) {
                        Text("FIDO2 hmac-secret (All Vendors, Built-In)").tag(HardwareKeyMode.fido2HmacSecret)
                        Text("YubiKey OTP Challenge-Response (ykchalresp)").tag(HardwareKeyMode.chalRespHmacSha1)
                    }
                    .pickerStyle(.radioGroup)
                }

                if hwkeyModeChoice == .chalRespHmacSha1 {
                    Picker("OTP Slot", selection: $hwkeyChalRespSlot) {
                        Text("Slot 1").tag(UInt8(1))
                        Text("Slot 2 (Recommended)").tag(UInt8(2))
                    }
                    .pickerStyle(.segmented)
                }
            }

            if mode == .addBackup {
                VStack(alignment: .leading, spacing: DS.space8) {
                    Text("Existing Enrolled Key FIDO2 PIN (optional)")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    SecureField("Leave empty if no PIN is set", text: $hwkeyUnlockPinInput)
                        .textFieldStyle(.roundedBorder)
                }
            }

            if mode == .verify || mode == .unseal || mode == .unlockPin || hwkeyModeChoice == .fido2HmacSecret {
                VStack(alignment: .leading, spacing: DS.space8) {
                    Text(mode == .addBackup ? "New Key FIDO2 PIN (optional)" : "FIDO2 PIN (optional unless set on key)")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                    SecureField("Leave empty if no PIN is set", text: $hwkeyPinInput)
                        .textFieldStyle(.roundedBorder)
                }
            }

            if mode == .unseal {
                Toggle("Keep .crypto_seed.hwkey alongside unsealed .crypto_seed", isOn: $hwkeyKeepSealed)
                    .font(DS.Typography.uiBody)
            }

            if let progress = store.hwkeyProgressMessage, !progress.isEmpty {
                HStack(spacing: DS.space8) {
                    ProgressView().controlSize(.small)
                    Text(progress)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.primaryText)
                }
            }

            if let err = hwkeySheetError, !err.isEmpty {
                Text(err)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.error)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    store.hwkeyPinPromptReason = nil
                    activeHwkeySheet = nil
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(store.isHwkeyOperationInFlight)

                Button(hwkeySheetActionLabel(mode)) {
                    submitHardwareKeySheet(mode: mode)
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(store.isHwkeyOperationInFlight)
            }
        }
        .padding(DS.space24)
        .frame(width: 480)
    }

    private func hwkeySheetTitle(_ mode: HwkeySheetMode) -> String {
        switch mode {
        case .enroll: return "Enroll Hardware Security Key"
        case .addBackup: return "Add Backup Hardware Key"
        case .verify: return "Verify Hardware Key Unlock"
        case .unseal: return "Unseal Identity Seed"
        case .unlockPin: return "Enter FIDO2 Security Key PIN"
        }
    }

    private func hwkeySheetSubtitle(_ mode: HwkeySheetMode) -> String {
        switch mode {
        case .enroll:
            return "Attach your USB security key. FIDO2 enrollment will blink twice (once to create the hmac-secret credential, once to seal the seed). Plaintext .crypto_seed will be wiped from disk and macOS Keychain."
        case .addBackup:
            return "First authenticate with an already-enrolled key, then enroll your backup key (can be a different vendor or mode)."
        case .verify:
            return "Test unlocking .crypto_seed.hwkey in memory without writing plaintext to disk."
        case .unseal:
            return "Decrypt .crypto_seed.hwkey back into a local 0600 .crypto_seed file."
        case .unlockPin:
            return "Your FIDO2 security key requires its PIN before unlocking this ncmesh identity."
        }
    }

    private func hwkeySheetActionLabel(_ mode: HwkeySheetMode) -> String {
        switch mode {
        case .enroll: return "Enroll & Seal"
        case .addBackup: return "Add Backup Key"
        case .verify: return "Verify"
        case .unseal: return "Unseal Seed"
        case .unlockPin: return "Unlock & Connect"
        }
    }

    private func submitHardwareKeySheet(mode: HwkeySheetMode) {
        hwkeySheetError = nil
        let pinOpt = hwkeyPinInput.isEmpty ? nil : hwkeyPinInput
        let unlockPinOpt = hwkeyUnlockPinInput.isEmpty ? nil : hwkeyUnlockPinInput
        let label = hwkeyLabelInput.trimmingCharacters(in: .whitespacesAndNewlines)

        Task {
            do {
                switch mode {
                case .enroll:
                    try await store.enrollHardwareKey(
                        mode: hwkeyModeChoice,
                        label: label.isEmpty ? "primary-key" : label,
                        chalRespSlot: hwkeyChalRespSlot,
                        pin: pinOpt,
                        pinRequired: hwkeyPinRequired || pinOpt != nil
                    )
                case .addBackup:
                    try await store.addBackupHardwareKey(
                        unlockPin: unlockPinOpt,
                        newMode: hwkeyModeChoice,
                        newLabel: label.isEmpty ? "backup-key" : label,
                        newChalRespSlot: hwkeyChalRespSlot,
                        newPin: pinOpt,
                        newPinRequired: hwkeyPinRequired || pinOpt != nil
                    )
                case .verify:
                    try await store.verifyHardwareKey(pin: pinOpt)
                case .unseal:
                    try await store.unsealHardwareKey(pin: pinOpt, keepSealed: hwkeyKeepSealed)
                case .unlockPin:
                    await store.connectWithHardwareKey(pin: pinOpt)
                    if let err = store.lastHwkeyError {
                        hwkeySheetError = err
                        return
                    }
                }
                hwkeyPinInput = ""
                hwkeyUnlockPinInput = ""
                activeHwkeySheet = nil
            } catch {
                hwkeySheetError = error.localizedDescription
            }
        }
    }

    private var identityBackupSection: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            HairlineDivider(subtle: true)
                .padding(.bottom, DS.space4)

            HStack(alignment: .firstTextBaseline, spacing: DS.space12) {
                VStack(alignment: .leading, spacing: 4) {
                    EyebrowLabel("Identity Backup & Portability")
                    Text("Encrypted .ncmesh-id files bundle your 32-byte root seed, paired peers, and anti-replay counters for macOS, Linux, FreeBSD, and Windows. All derived and imported local identities share a single master key.")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space12)

                SemanticPill(
                    text: identitySeedPostureLabel,
                    tone: isKeychainMasterKeyActive ? .ok : .neutral,
                    showDot: true,
                    horizontalPadding: 9,
                    verticalPadding: 3
                )
            }

            HStack(spacing: DS.space8) {
                Text("Target identity:")
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)

                SemanticPill(
                    text: store.focusedIdentityId,
                    tone: store.focusedIdentityId == "default" ? .ok : .primary,
                    isMonospaced: true,
                    showDot: true,
                    horizontalPadding: 8,
                    verticalPadding: 2
                )

                Text("ID \(store.localIdentity.shortId)")
                    .font(DS.Typography.metaMono)
                    .foregroundStyle(DS.Colors.secondaryText)

                Spacer(minLength: DS.space8)

                if store.identities.count > 1 {
                    Button("Switch Identity…") {
                        store.selectedTab = .identities
                    }
                    .buttonStyle(SecondaryActionButtonStyle(compact: true))
                }
            }

            let isExtensionDisconnected = (
                store.engineMode == .systemExtension && store.extensionConnectionStatus != .connected
            )
            let isFocusedEphemeral = (store.focusedIdentitySummary?.ephemeral == true)

            HStack(spacing: DS.space12) {
                Button("Export Encrypted Backup…") {
                    beginExportFlow()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(
                    store.engineMode == .preview
                        || store.isIdentityBackupInFlight
                        || isExtensionDisconnected
                )

                Button("Import Backup…") {
                    beginImportFilePicker()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(
                    store.engineMode == .preview
                        || store.isIdentityBackupInFlight
                        || isExtensionDisconnected
                        || isFocusedEphemeral
                )
                .help(
                    isFocusedEphemeral
                        ? "Cannot import a persistent backup into an ephemeral identity."
                        : "Restore an encrypted .ncmesh-id backup into '\(store.focusedIdentityId)'"
                )

                if store.isIdentityBackupInFlight {
                    ProgressView()
                        .controlSize(.small)
                }

                Spacer()
            }

            if let status = store.lastIdentityBackupStatus, !status.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .ok, size: 7)
                    Text(status)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.ok)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let err = store.lastIdentityBackupError, !err.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .error, size: 7)
                    Text(err)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    // MARK: - Local Agent MCP Endpoint

    private var localAgentMcpSection: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            HairlineDivider(subtle: true)
                .padding(.bottom, DS.space4)

            HStack(alignment: .firstTextBaseline, spacing: DS.space12) {
                VStack(alignment: .leading, spacing: 4) {
                    EyebrowLabel("Local Agent MCP Endpoint")
                    Text("Loopback 127.0.0.1 Streamable HTTP MCP server · Host-pinned · browser Origin rejected · live access to identities, pairing, relays, and *.mesh DNS.")
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: DS.space12)

                Toggle("Enable Local MCP", isOn: localMcpBinding)
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .labelsHidden()
            }

            HStack(spacing: DS.space12) {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: store.localMcpEnabled ? .ok : .neutral, size: 7)
                    Text(store.localMcpMaskedEndpoint.map { "http://\($0)" } ?? "Disabled")
                        .font(DS.Typography.uiMono)
                        .monospacedDigit()
                        .foregroundStyle(store.localMcpEnabled ? DS.Colors.primaryText : DS.Colors.secondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .padding(.horizontal, DS.space12)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                        .fill(DS.Colors.inputBackground)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: DS.radiusControl, style: .continuous)
                        .strokeBorder(DS.Colors.border, lineWidth: 1)
                )

                if let url = store.localMcpEndpointURL, store.localMcpEnabled {
                    CopyButton(
                        label: "Copy MCP URL",
                        textToCopy: url,
                        isMonospaced: false,
                        compact: false,
                        concealed: true
                    )

                    CopyButton(
                        label: "Copy Stdio Config",
                        textToCopy: store.localMcpStdioConfigJson,
                        isMonospaced: false,
                        compact: false
                    )
                    .help("Copy ready-to-paste MCP client JSON config using NcmeshApp --mcp-stdio")

                    Button("Rotate Token") {
                        store.rotateLocalMcpToken()
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                }

                Spacer()
            }

            if let mcpErr = store.localMcpError, !mcpErr.isEmpty {
                HStack(spacing: DS.space8) {
                    StatusDotView(tone: .error, size: 7)
                    Text(mcpErr)
                        .font(DS.Typography.meta)
                        .foregroundStyle(DS.Colors.error)
                }
            }
        }
    }

    private var localMcpBinding: Binding<Bool> {
        Binding(
            get: { store.localMcpEnabled },
            set: { store.setLocalMcpEnabled($0) }
        )
    }

    private func backupPassphraseSheet(mode: BackupSheetMode) -> some View {
        let isExport = (mode == .exportBackup)
        let minLen = store.settings.identitySecurity.minBackupPassphraseLength
        let canSubmit: Bool = {
            guard !store.isIdentityBackupInFlight else { return false }
            guard passphraseInput.utf8.count >= minLen else { return false }
            if isExport {
                return passphraseInput == confirmPassphraseInput
            }
            return true
        }()

        return VStack(alignment: .leading, spacing: DS.space16) {
            VStack(alignment: .leading, spacing: 6) {
                EyebrowLabel(isExport ? "Cross-OS Encrypted Backup" : "Restore Identity Backup")
                Text(
                    isExport
                        ? "Export Encrypted Identity (\(store.focusedIdentityId))"
                        : "Import Encrypted Identity (\(store.focusedIdentityId))"
                )
                .font(DS.Typography.sectionTitle)
                .foregroundStyle(DS.Colors.primaryText)

                if isExport {
                    Text("Exporting identity '\(store.focusedIdentityId)' (\(store.localIdentity.shortId)). Choose a strong passphrase (at least \(minLen) characters). Touch ID or your macOS password will be requested before sealing.")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Enter the passphrase for \(pendingImportFilename.isEmpty ? "the selected backup" : pendingImportFilename). This replaces identity '\(store.focusedIdentityId)' and reloads its tunnel state.")
                        .font(DS.Typography.uiBody)
                        .foregroundStyle(DS.Colors.secondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: DS.space12) {
                SecureField("Backup passphrase (min \(minLen) characters)", text: $passphraseInput)
                    .textFieldStyle(.roundedBorder)

                if isExport {
                    SecureField("Confirm backup passphrase", text: $confirmPassphraseInput)
                        .textFieldStyle(.roundedBorder)

                    if !confirmPassphraseInput.isEmpty && passphraseInput != confirmPassphraseInput {
                        Text("Passphrases do not match.")
                            .font(DS.Typography.meta)
                            .foregroundStyle(DS.Colors.warn)
                    }
                }
            }

            HStack(alignment: .top, spacing: DS.space8) {
                StatusDotView(tone: .warn, size: 7)
                    .padding(.top, 5)
                Text("Never run the same identity simultaneously on two online devices — parallel sessions trigger anti-replay floor conflicts.")
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.secondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let sheetError = sheetErrorMessage, !sheetError.isEmpty {
                Text(sheetError)
                    .font(DS.Typography.meta)
                    .foregroundStyle(DS.Colors.error)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Button("Cancel") {
                    dismissBackupSheet()
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(store.isIdentityBackupInFlight)

                Spacer()

                Button(isExport ? "Authenticate & Export…" : "Authenticate & Restore") {
                    submitBackupSheet(mode: mode)
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(!canSubmit)
            }
        }
        .padding(DS.space24)
        .frame(width: 460)
    }

    private func beginExportFlow() {
        passphraseInput = ""
        confirmPassphraseInput = ""
        sheetErrorMessage = nil
        activeBackupSheet = .exportBackup
    }

    private func beginImportFilePicker() {
        let panel = NSOpenPanel()
        panel.title = "Select Encrypted ncmesh Identity Backup"
        panel.prompt = "Choose Backup"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        var types: [UTType] = [.plainText, .data]
        if let customType = UTType(filenameExtension: store.settings.identitySecurity.backupFileExtension) {
            types.insert(customType, at: 0)
        }
        panel.allowedContentTypes = types

        guard panel.runModal() == .OK, let url = panel.url else {
            return
        }
        do {
            let contents = try String(contentsOf: url, encoding: .utf8)
            pendingImportArmored = contents
            pendingImportFilename = url.lastPathComponent
            passphraseInput = ""
            confirmPassphraseInput = ""
            sheetErrorMessage = nil
            activeBackupSheet = .importBackup
        } catch {
            store.lastIdentityBackupError = "Could not read backup file: \(error.localizedDescription)"
        }
    }

    private func submitBackupSheet(mode: BackupSheetMode) {
        let passphrase = passphraseInput
        sheetErrorMessage = nil

        Task { @MainActor in
            do {
                switch mode {
                case .exportBackup:
                    let targetId = store.focusedIdentityId
                    let payload = try await store.exportIdentityBackup(identityId: targetId, passphrase: passphrase)
                    guard let armored = payload.armored else {
                        sheetErrorMessage = "Backup export returned empty payload."
                        return
                    }
                    let savePanel = NSSavePanel()
                    savePanel.title = "Save Encrypted ncmesh Identity Backup (\(targetId))"
                    savePanel.nameFieldStringValue = targetId == "default"
                        ? store.settings.identitySecurity.defaultBackupFilename
                        : "ncmesh-identity-\(targetId).\(store.settings.identitySecurity.backupFileExtension)"
                    savePanel.canCreateDirectories = true
                    if let customType = UTType(filenameExtension: store.settings.identitySecurity.backupFileExtension) {
                        savePanel.allowedContentTypes = [customType]
                    }
                    guard savePanel.runModal() == .OK, let destination = savePanel.url else {
                        dismissBackupSheet()
                        return
                    }
                    try VpnStore.writePrivateBackupFile(armored, to: destination, settings: store.settings)
                    store.lastIdentityBackupStatus = "Saved encrypted backup for '\(targetId)' (0600) to \(destination.lastPathComponent)."
                    dismissBackupSheet()

                case .importBackup:
                    let targetId = store.focusedIdentityId
                    let armored = pendingImportArmored
                    _ = try await store.importIdentityBackup(identityId: targetId, armoredBackup: armored, passphrase: passphrase)
                    dismissBackupSheet()
                }
            } catch IdentityBackupError.authenticationCancelled {
                sheetErrorMessage = "Authentication cancelled."
            } catch {
                sheetErrorMessage = error.localizedDescription
            }
        }
    }

    private func dismissBackupSheet() {
        passphraseInput = ""
        confirmPassphraseInput = ""
        pendingImportArmored = ""
        pendingImportFilename = ""
        sheetErrorMessage = nil
        activeBackupSheet = nil
    }

    // MARK: - Redacted Diagnostics Bundle

    private var diagnosticsSection: some View {
        VStack(alignment: .leading, spacing: DS.space12) {
            HairlineDivider(subtle: true)
                .padding(.bottom, DS.space4)

            HStack {
                EyebrowLabel("Redacted Diagnostics Bundle")
                Spacer()
                CopyButton(
                    label: "Copy Redacted",
                    textToCopy: store.diagnosticsBundle,
                    compact: true
                )
            }

            ScrollView(.horizontal, showsIndicators: true) {
                Text(store.diagnosticsBundle)
                    .font(DS.Typography.metaMono)
                    .monospacedDigit()
                    .foregroundStyle(DS.Colors.secondaryText)
                    .lineSpacing(4)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(DS.space20)
            .background(
                RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                    .fill(DS.Colors.inputBackground)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DS.radiusTable, style: .continuous)
                    .strokeBorder(DS.Colors.border, lineWidth: 1)
            )
        }
    }

    // MARK: - Bindings

    private var splitDnsBinding: Binding<Bool> {
        Binding(
            get: { store.splitDnsEnabled },
            set: { store.setSplitDnsEnabled($0) }
        )
    }

    private var cgnatBinding: Binding<Bool> {
        Binding(
            get: { store.ipv4CgnatEnabled },
            set: { store.setIpv4CgnatEnabled($0) }
        )
    }

    private var lockPairingBinding: Binding<Bool> {
        Binding(
            get: { !store.inboundPairingAllowed },
            set: { locked in store.setInboundPairingAllowed(!locked) }
        )
    }

    private var communityRelaysBinding: Binding<Bool> {
        Binding(
            get: { store.communityRelaysEnabled },
            set: { store.setCommunityRelaysEnabled($0) }
        )
    }
}
