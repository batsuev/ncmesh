import NcmeshVoiceCore
import SwiftUI
import UIKit

struct ContactsTabView: View {
    @Bindable var store: VoiceCallStore
    @State private var showAddSheet: Bool = false
    @State private var nameDraft: String = ""
    @State private var cardDraft: String = ""

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            if store.contacts.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "person.crop.circle.badge.plus")
                        .font(.system(size: 40))
                        .foregroundStyle(VoicePalette.teal)
                    Text("No Saved Contacts")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(VoicePalette.text)
                    Text("Save a friend's ncmesh-call: card or ncmesh:// address for 1-tap direct calling.")
                        .font(.system(size: 13))
                        .foregroundStyle(VoicePalette.muted)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 36)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .background(VoicePalette.bg)
            } else {
                List {
                    ForEach(store.contacts) { contact in
                        HStack(spacing: 12) {
                            VoiceAvatar(name: contact.name, seed: contact.callCard, size: 42)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(contact.name)
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(VoicePalette.text)
                                Text(contact.callCard)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(VoicePalette.muted)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            Spacer()
                            Button {
                                store.dialOrJoin(contact.callCard)
                            } label: {
                                Image(systemName: "phone.fill")
                                    .foregroundStyle(VoicePalette.green)
                                    .padding(10)
                                    .background(VoicePalette.greenSoft, in: Circle())
                            }
                            .buttonStyle(.plain)
                        }
                        .listRowBackground(VoicePalette.surface)
                        .swipeActions {
                            Button("Delete", role: .destructive) {
                                store.removeContact(contact.callCard)
                            }
                        }
                    }
                }
                .scrollContentBackground(.hidden)
                .background(VoicePalette.bg)
            }

            Button {
                showAddSheet = true
            } label: {
                Image(systemName: "plus")
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(Color.black)
                    .frame(width: 56, height: 56)
                    .background(VoicePalette.teal, in: Circle())
                    .shadow(radius: 8)
            }
            .padding(20)
        }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                Form {
                    Section("Contact Name") {
                        TextField("Optional (auto-detected from Call Card)", text: $nameDraft)
                    }
                    Section("Call Card or ncmesh:// Address") {
                        TextEditor(text: $cardDraft)
                            .font(.system(size: 12, design: .monospaced))
                            .frame(minHeight: 90)
                        Button("Paste from Clipboard") {
                            if let clip = UIPasteboard.general.string {
                                cardDraft = clip
                            }
                        }
                    }
                }
                .navigationTitle("Add Contact")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { showAddSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") {
                            if store.saveContact(name: nameDraft, callCard: cardDraft) {
                                nameDraft = ""
                                cardDraft = ""
                                showAddSheet = false
                            }
                        }
                    }
                }
            }
        }
    }
}
