//! The five main workspace views with macOS SwiftUI parity:
//! 1. Peers & Paths (`PeersView.swift`)
//! 2. Relays (`RelaysView.swift`)
//! 3. Pair & Share (`PairShareView.swift`)
//! 4. Live Events (`LiveEventsView.swift`)
//! 5. Tunnel & Security (`TunnelSecurityView.swift`)

use std::collections::HashSet;
use std::time::Instant;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Sense, TextEdit, Vec2};
use ncmesh_vpn_core::{UriPreview, VpnSettings};

use crate::backend::{BackendCommand, BackendHandle};
use crate::model::{
    BackendState, EventFilter, MainTab, PeerSnapshot, RuntimeMode, SemanticTone, format_bytes,
    format_uptime,
};
use crate::settings::{DesktopUiSettings, ThemeColors};
use crate::widgets::{
    ControlSize, QrTextureCache, copy_button, danger_button, dual_telemetry_chart, eyebrow,
    hairline, hairline_card, hop_topology_strip, parse_tone, primary_button, progress_bar,
    secondary_button, segmented_control, semantic_pill, styled_text_input, three_column_strip,
    tone_color, two_column_split,
};

/// Mutable UI-only form, filter, and copy-feedback state kept local to the render thread.
pub struct UiViewState {
    pub peer_search_query: String,
    pub selected_peer_id: Option<String>,
    pub rename_peer_id: Option<String>,
    pub rename_input: String,
    pub confirm_remove_peer_id: Option<String>,

    pub new_relay_input: String,
    pub new_relay_is_tcp: bool,
    pub collapsed_relays: HashSet<String>,

    pub pair_uri_input: String,
    pub cached_preview_raw: String,
    pub cached_preview: Option<UriPreview>,
    pub share_permanent_private: bool,
    pub share_include_relays: bool,
    pub share_include_direct: bool,
    pub qr_cache: QrTextureCache,

    pub event_filter: EventFilter,

    pub copied_share_at: Option<Instant>,
    pub copied_peer_ipv6_at: Option<Instant>,
    pub copied_diag_at: Option<Instant>,
}

impl Default for UiViewState {
    fn default() -> Self {
        Self {
            peer_search_query: String::new(),
            selected_peer_id: None,
            rename_peer_id: None,
            rename_input: String::new(),
            confirm_remove_peer_id: None,
            new_relay_input: String::new(),
            new_relay_is_tcp: false,
            collapsed_relays: HashSet::new(),
            pair_uri_input: String::new(),
            cached_preview_raw: String::new(),
            cached_preview: None,
            share_permanent_private: true,
            share_include_relays: true,
            share_include_direct: false,
            qr_cache: QrTextureCache::default(),
            event_filter: EventFilter::All,
            copied_share_at: None,
            copied_peer_ipv6_at: None,
            copied_diag_at: None,
        }
    }
}

// MARK: - 1. Peers & Paths View

#[allow(clippy::too_many_arguments)]
pub fn show_peers_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    selected_tab: &mut MainTab,
    backend: &BackendHandle,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    // Header: Peers + Filter peers… + Wake + "+ Pair" — all locked to 34px Standard height
    ui.horizontal(|ui| {
        ui.set_min_height(layout.control_height());
        ui.label(
            RichText::new("Peers")
                .size(typo.section_title())
                .strong()
                .color(theme.primary_text),
        );

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if primary_button(
                ui,
                "+ Pair",
                true,
                ControlSize::Standard,
                false,
                theme,
                settings,
            )
            .clicked()
            {
                *selected_tab = MainTab::PairShare;
            }
            if secondary_button(
                ui,
                "Wake",
                snap.running,
                ControlSize::Standard,
                theme,
                settings,
            )
            .on_hover_text("Trigger OS wake / re-probe active circuits")
            .clicked()
            {
                backend.send(BackendCommand::NotifyWake);
            }
            if !snap.peers.is_empty() {
                styled_text_input(
                    ui,
                    &mut view.peer_search_query,
                    190.0,
                    ControlSize::Standard,
                    "Filter peers…",
                    false,
                    theme,
                    settings,
                );
            }
        });
    });

    ui.add_space(layout.space_md());

    if snap.peers.is_empty() {
        show_empty_peers_card(ui, state, view, selected_tab, theme, settings);
        return;
    }

    // Filtered peer list
    let query = view.peer_search_query.trim().to_ascii_lowercase();
    let filtered: Vec<&PeerSnapshot> = snap
        .peers
        .iter()
        .filter(|p| {
            query.is_empty()
                || p.name.to_ascii_lowercase().contains(&query)
                || p.short_id.to_ascii_lowercase().contains(&query)
                || p.overlay_ipv6.to_ascii_lowercase().contains(&query)
                || p.transport_label.to_ascii_lowercase().contains(&query)
        })
        .collect();

    if view
        .selected_peer_id
        .as_ref()
        .is_none_or(|id| !snap.peers.iter().any(|p| &p.id == id))
    {
        view.selected_peer_id = snap.peers.first().map(|p| p.id.clone());
    }

    // Clean 5-column Hairline Peers Table (Peer | Transport | RTT | Loss | Throughput)
    // Deterministic left-to-right column widths so columns never overlap at any window size.
    hairline_card(ui, theme, settings, Margin::ZERO, |ui| {
        let table_inner_w = (ui.available_width() - 32.0).max(520.0);
        let col_gap = 8.0_f32;
        let tp_w = 136.0_f32;
        let loss_w = 56.0_f32;
        let rtt_w = 68.0_f32;
        let transport_w = 132.0_f32;
        let peer_w =
            (table_inner_w - tp_w - loss_w - rtt_w - transport_w - col_gap * 4.0).max(120.0);

        // Table Header
        egui::Frame::new()
            .fill(theme.table_header_bg)
            .corner_radius(CornerRadius {
                nw: layout.table_radius(),
                ne: layout.table_radius(),
                sw: 0,
                se: 0,
            })
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = col_gap;
                    ui.allocate_ui(Vec2::new(peer_w, 18.0), |ui| {
                        ui.set_min_width(peer_w);
                        ui.set_max_width(peer_w);
                        eyebrow(ui, "Peer", theme, settings);
                    });
                    ui.allocate_ui(Vec2::new(transport_w, 18.0), |ui| {
                        ui.set_min_width(transport_w);
                        ui.set_max_width(transport_w);
                        eyebrow(ui, "Transport", theme, settings);
                    });
                    ui.allocate_ui(Vec2::new(rtt_w, 18.0), |ui| {
                        ui.set_min_width(rtt_w);
                        ui.set_max_width(rtt_w);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            eyebrow(ui, "RTT", theme, settings);
                        });
                    });
                    ui.allocate_ui(Vec2::new(loss_w, 18.0), |ui| {
                        ui.set_min_width(loss_w);
                        ui.set_max_width(loss_w);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            eyebrow(ui, "Loss", theme, settings);
                        });
                    });
                    ui.allocate_ui(Vec2::new(tp_w, 18.0), |ui| {
                        ui.set_min_width(tp_w);
                        ui.set_max_width(tp_w);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            eyebrow(ui, "Throughput", theme, settings);
                        });
                    });
                });
            });

        hairline(ui, false, theme);

        if filtered.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(layout.space_lg());
                ui.label(
                    RichText::new(format!("No peers match \"{}\".", view.peer_search_query))
                        .size(typo.ui_body())
                        .color(theme.secondary_text),
                );
                ui.add_space(layout.space_lg());
            });
        } else {
            for (idx, peer) in filtered.iter().enumerate() {
                if idx > 0 {
                    hairline(ui, true, theme);
                }
                let selected = view.selected_peer_id.as_deref() == Some(peer.id.as_str());
                let row_bg = if selected {
                    theme.row_selected
                } else {
                    Color32::TRANSPARENT
                };
                let resp = egui::Frame::new()
                    .fill(row_bg)
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = col_gap;
                            ui.allocate_ui(Vec2::new(peer_w, 36.0), |ui| {
                                ui.set_min_width(peer_w);
                                ui.set_max_width(peer_w);
                                ui.horizontal(|ui| {
                                    let (dot_rect, _) =
                                        ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                                    ui.painter().circle_filled(
                                        dot_rect.center(),
                                        4.0,
                                        tone_color(parse_tone(&peer.status), theme),
                                    );
                                    ui.add_space(4.0);
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&peer.name)
                                                        .size(typo.body_row())
                                                        .strong()
                                                        .color(theme.primary_text),
                                                )
                                                .truncate(),
                                            );
                                            if peer.is_active_exit {
                                                semantic_pill(
                                                    ui,
                                                    "EXIT",
                                                    SemanticTone::Primary,
                                                    false,
                                                    theme,
                                                    settings,
                                                );
                                            }
                                        });
                                        ui.label(
                                            RichText::new(&peer.short_id)
                                                .size(typo.eyebrow())
                                                .monospace()
                                                .color(theme.secondary_text),
                                        );
                                    });
                                });
                            });

                            ui.allocate_ui(Vec2::new(transport_w, 32.0), |ui| {
                                ui.set_min_width(transport_w);
                                ui.set_max_width(transport_w);
                                semantic_pill(
                                    ui,
                                    if snap.running {
                                        &peer.transport_label
                                    } else {
                                        "Offline"
                                    },
                                    if snap.running {
                                        parse_tone(&peer.transport_kind)
                                    } else {
                                        SemanticTone::Neutral
                                    },
                                    false,
                                    theme,
                                    settings,
                                );
                            });

                            ui.allocate_ui(Vec2::new(rtt_w, 24.0), |ui| {
                                ui.set_min_width(rtt_w);
                                ui.set_max_width(rtt_w);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let rtt = if snap.running {
                                            peer.rtt_ms
                                                .or(peer.last_ping_rtt_ms)
                                                .map(|m| format!("{m} ms"))
                                                .unwrap_or_else(|| "—".to_string())
                                        } else {
                                            "—".to_string()
                                        };
                                        ui.label(
                                            RichText::new(rtt)
                                                .size(typo.ui_body())
                                                .monospace()
                                                .strong()
                                                .color(theme.primary_text),
                                        );
                                    },
                                );
                            });

                            ui.allocate_ui(Vec2::new(loss_w, 24.0), |ui| {
                                ui.set_min_width(loss_w);
                                ui.set_max_width(loss_w);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let loss = if snap.running {
                                            peer.loss_pct
                                                .map(|l| format!("{l:.1}%"))
                                                .unwrap_or_else(|| "—".to_string())
                                        } else {
                                            "—".to_string()
                                        };
                                        ui.label(
                                            RichText::new(loss)
                                                .size(typo.ui_body())
                                                .monospace()
                                                .color(theme.secondary_text),
                                        );
                                    },
                                );
                            });

                            ui.allocate_ui(Vec2::new(tp_w, 36.0), |ui| {
                                ui.set_min_width(tp_w);
                                ui.set_max_width(tp_w);
                                ui.with_layout(egui::Layout::top_down(egui::Align::RIGHT), |ui| {
                                    let mbps = if snap.running && peer.status == "connected" {
                                        format!("{:.1}/{:.1}M", peer.rx_mbps, peer.tx_mbps)
                                    } else {
                                        "—".to_string()
                                    };
                                    ui.label(
                                        RichText::new(mbps)
                                            .size(typo.ui_body())
                                            .monospace()
                                            .color(theme.primary_text),
                                    );
                                    let total = peer.rx_bytes.saturating_add(peer.tx_bytes);
                                    if total > 0 || peer.status == "connected" {
                                        ui.label(
                                            RichText::new(format_bytes(total))
                                                .size(typo.eyebrow())
                                                .monospace()
                                                .color(theme.secondary_text),
                                        );
                                    }
                                });
                            });
                        });
                    })
                    .response
                    .interact(Sense::click());

                if resp.clicked() {
                    view.selected_peer_id = Some(peer.id.clone());
                    view.rename_peer_id = None;
                    view.confirm_remove_peer_id = None;
                }
            }
        }
    });

    // Selected Peer Inspector
    let Some(peer) = snap
        .peers
        .iter()
        .find(|p| Some(p.id.as_str()) == view.selected_peer_id.as_deref())
    else {
        return;
    };

    ui.add_space(layout.space_xl());
    hairline(ui, false, theme);
    ui.add_space(layout.space_lg());
    show_peer_inspector(ui, peer, snap.running, view, backend, theme, settings);
}

fn show_empty_peers_card(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    selected_tab: &mut MainTab,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    hairline_card(ui, theme, settings, Margin::same(24), |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    let (dot_rect, _) =
                        ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                    ui.painter().circle_filled(
                        dot_rect.center(),
                        4.0,
                        tone_color(state.connection_tone(), theme),
                    );
                    let heading = if snap.running {
                        "This Host is Online"
                    } else {
                        "Mesh Engine Offline"
                    };
                    ui.label(
                        RichText::new(heading)
                            .size(typo.body_row())
                            .strong()
                            .color(theme.primary_text),
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "No peers paired yet. Copy this host's pairing URI to share with another node, or paste a peer's ncmesh:// URI to connect.",
                    )
                    .size(typo.ui_body())
                    .color(theme.secondary_text),
                );
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                semantic_pill(
                    ui,
                    state.mode.short_label(),
                    if snap.running {
                        SemanticTone::Ok
                    } else {
                        SemanticTone::Neutral
                    },
                    false,
                    theme,
                    settings,
                );
            });
        });

        ui.add_space(layout.space_lg());
        hairline(ui, true, theme);
        ui.add_space(layout.space_md());

        // 4-Column Architectural Identity Strip with proportional widths so full IPv6 stays on 1 line
        let avail = ui.available_width().max(560.0);
        let gap = layout.space_md();
        let inner = (avail - gap * 3.0).max(480.0);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.allocate_ui_with_layout(
                Vec2::new(inner * 0.24, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    identity_cell(ui, "Node FQDN", &snap.local.fqdn, theme, settings);
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(inner * 0.14, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    identity_cell(ui, "Short ID", &snap.local.short_id, theme, settings);
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(inner * 0.44, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    identity_cell(
                        ui,
                        "Overlay IPv6",
                        &snap.local.overlay_ipv6,
                        theme,
                        settings,
                    );
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(inner * 0.18, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    identity_cell(ui, "UDP Listen", &snap.local.listen_addr, theme, settings);
                },
            );
        });

        ui.add_space(layout.space_md());
        hairline(ui, true, theme);
        ui.add_space(layout.space_lg());

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = layout.space_sm();
            let share = state.share_uri.as_deref().unwrap_or("");
            copy_button(
                ui,
                "Copy My Pairing URI",
                share,
                &mut view.copied_share_at,
                false,
                ControlSize::Standard,
                false,
                theme,
                settings,
            );
            if primary_button(
                ui,
                "+ Pair a Peer",
                true,
                ControlSize::Standard,
                false,
                theme,
                settings,
            )
            .clicked()
            {
                *selected_tab = MainTab::PairShare;
            }
        });
    });
}

fn identity_cell(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    eyebrow(ui, label, theme, settings);
    ui.add_space(4.0);
    ui.label(
        RichText::new(if value.is_empty() { "—" } else { value })
            .size(settings.typography().ui_body())
            .monospace()
            .strong()
            .color(theme.primary_text),
    );
}

fn show_peer_inspector(
    ui: &mut egui::Ui,
    peer: &PeerSnapshot,
    vpn_running: bool,
    view: &mut UiViewState,
    backend: &BackendHandle,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();

    // Inspector Header (Identity + Action Buttons)
    ui.horizontal_wrapped(|ui| {
        let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
        ui.painter().circle_filled(
            dot_rect.center(),
            4.0,
            tone_color(parse_tone(&peer.status), theme),
        );
        ui.label(
            RichText::new(&peer.name)
                .size(typo.section_title())
                .strong()
                .color(theme.primary_text),
        );
        semantic_pill(
            ui,
            if vpn_running {
                &peer.transport_label
            } else {
                "Offline"
            },
            if vpn_running {
                parse_tone(&peer.transport_kind)
            } else {
                SemanticTone::Neutral
            },
            false,
            theme,
            settings,
        );
        ui.label(
            RichText::new(format!("{} · floor #{}", peer.role, peer.floor))
                .size(typo.meta())
                .monospace()
                .color(theme.secondary_text),
        );

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if view.confirm_remove_peer_id.as_deref() == Some(peer.id.as_str()) {
                if secondary_button(ui, "Cancel", true, ControlSize::Compact, theme, settings)
                    .clicked()
                {
                    view.confirm_remove_peer_id = None;
                }
                if danger_button(ui, "Confirm Remove", ControlSize::Compact, theme, settings)
                    .clicked()
                {
                    backend.send(BackendCommand::RemovePeer(peer.id.clone()));
                    view.confirm_remove_peer_id = None;
                }
            } else if secondary_button(ui, "Remove", true, ControlSize::Compact, theme, settings)
                .clicked()
            {
                view.confirm_remove_peer_id = Some(peer.id.clone());
            }

            if secondary_button(ui, "Rename…", true, ControlSize::Compact, theme, settings)
                .clicked()
            {
                view.rename_peer_id = Some(peer.id.clone());
                view.rename_input = peer.name.clone();
            }

            if peer.is_active_exit {
                if secondary_button(
                    ui,
                    "Clear Exit",
                    true,
                    ControlSize::Compact,
                    theme,
                    settings,
                )
                .clicked()
                {
                    backend.send(BackendCommand::SetExitNode(None));
                }
            } else if peer.can_exit
                && secondary_button(
                    ui,
                    "Use as Exit",
                    vpn_running,
                    ControlSize::Compact,
                    theme,
                    settings,
                )
                .clicked()
            {
                backend.send(BackendCommand::SetExitNode(Some(peer.id.clone())));
            }

            if secondary_button(
                ui,
                "Re-Probe",
                vpn_running,
                ControlSize::Compact,
                theme,
                settings,
            )
            .clicked()
            {
                backend.send(BackendCommand::ReprobePeer(peer.id.clone()));
            }
            if secondary_button(
                ui,
                "Ping",
                vpn_running,
                ControlSize::Compact,
                theme,
                settings,
            )
            .clicked()
            {
                backend.send(BackendCommand::PingPeer(peer.id.clone()));
            }
            copy_button(
                ui,
                "Copy IPv6",
                &peer.overlay_ipv6,
                &mut view.copied_peer_ipv6_at,
                false,
                ControlSize::Compact,
                false,
                theme,
                settings,
            );
        });
    });

    if !peer.note.is_empty() {
        ui.add_space(4.0);
        ui.label(
            RichText::new(&peer.note)
                .size(typo.ui_body())
                .color(theme.secondary_text),
        );
    }

    // Inline Rename Bar when triggered (all controls 34px Standard)
    if view.rename_peer_id.as_deref() == Some(peer.id.as_str()) {
        ui.add_space(layout.space_sm());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let r = styled_text_input(
                ui,
                &mut view.rename_input,
                230.0,
                ControlSize::Standard,
                "new-peer-name",
                false,
                theme,
                settings,
            );
            let submit = (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                || primary_button(
                    ui,
                    "Save Name",
                    !view.rename_input.trim().is_empty(),
                    ControlSize::Standard,
                    false,
                    theme,
                    settings,
                )
                .clicked();
            if submit && !view.rename_input.trim().is_empty() {
                backend.send(BackendCommand::RenamePeer {
                    peer_id: peer.id.clone(),
                    new_name: view.rename_input.trim().to_string(),
                });
                view.rename_peer_id = None;
            }
            if secondary_button(ui, "Cancel", true, ControlSize::Standard, theme, settings)
                .clicked()
            {
                view.rename_peer_id = None;
            }
        });
    }

    ui.add_space(layout.space_lg());

    // 2-Row × 4-Column Architectural Hairline Stats Grid (matching macOS peerStatsGrid)
    hairline_card(ui, theme, settings, Margin::same(16), |ui| {
        ui.columns(4, |cols| {
            let rtt_val = peer
                .rtt_ms
                .or(peer.last_ping_rtt_ms)
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "—".to_string());
            let rtt_sub = match (peer.rtt_min_ms, peer.rtt_max_ms) {
                (Some(lo), Some(hi)) => format!("min {lo} · max {hi} ms"),
                _ => "probing".to_string(),
            };
            stat_cell(&mut cols[0], "RTT", &rtt_val, &rtt_sub, theme, settings);

            let jitter_val = peer
                .jitter_ms
                .map(|j| format!("{j:.1} ms"))
                .unwrap_or_else(|| "—".to_string());
            let loss_sub = peer
                .loss_pct
                .map(|l| format!("loss {l:.1}%"))
                .unwrap_or_else(|| "loss —".to_string());
            stat_cell(
                &mut cols[1],
                "Jitter / Loss",
                &jitter_val,
                &loss_sub,
                theme,
                settings,
            );

            let tp_val = format!("RX {:.1} / TX {:.1} Mbps", peer.rx_mbps, peer.tx_mbps);
            let tp_sub = format!("{} rx · {} tx pkts", peer.rx_packets, peer.tx_packets);
            stat_cell(
                &mut cols[2],
                "Throughput",
                &tp_val,
                &tp_sub,
                theme,
                settings,
            );

            let bytes_val = format_bytes(peer.rx_bytes.saturating_add(peer.tx_bytes));
            let bytes_sub = format!(
                "RX {} · TX {}",
                format_bytes(peer.rx_bytes),
                format_bytes(peer.tx_bytes)
            );
            stat_cell(
                &mut cols[3],
                "Transferred",
                &bytes_val,
                &bytes_sub,
                theme,
                settings,
            );
        });

        ui.add_space(layout.space_md());
        hairline(ui, true, theme);
        ui.add_space(layout.space_md());

        ui.columns(4, |cols| {
            stat_cell(
                &mut cols[0],
                "Session Uptime",
                &format_uptime(peer.session_uptime_sec),
                &format!("{} reconnects", peer.reconnects_total),
                theme,
                settings,
            );
            stat_cell(
                &mut cols[1],
                "Rekeys / Moves",
                &format!("{} / {}", peer.rekeys_total, peer.migrations_total),
                "ML-KEM-768",
                theme,
                settings,
            );
            stat_cell(
                &mut cols[2],
                "L3 Anti-Spoof",
                &format!("{} drops", peer.spoof_drops),
                &format!("{} non-IP · {} tx drops", peer.non_ip_drops, peer.tx_drops),
                theme,
                settings,
            );
            stat_cell(
                &mut cols[3],
                "Endpoint",
                peer.endpoint.as_deref().unwrap_or("—"),
                &format!("{} hop(s)", peer.hop_count),
                theme,
                settings,
            );
        });
    });

    ui.add_space(layout.space_lg());

    // Active Route Trace
    eyebrow(ui, "Active Route Trace", theme, settings);
    ui.add_space(layout.space_sm());
    hop_topology_strip(ui, &peer.hops, &peer.edges, theme, settings);

    ui.add_space(layout.space_lg());
    hairline(ui, true, theme);
    ui.add_space(layout.space_lg());

    // 2-Column with explicit 24px gutter: Live Dual-Series Telemetry Chart + Path Score Comparison
    two_column_split(
        ui,
        24.0,
        |left| {
            left.horizontal(|ui| {
                eyebrow(ui, "Live Telemetry", theme, settings);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{:.1}/{:.1} Mbps", peer.rx_mbps, peer.tx_mbps))
                            .size(typo.eyebrow())
                            .monospace()
                            .color(theme.ok),
                    );
                    ui.add_space(8.0);
                    let rtt_lbl = peer
                        .rtt_ms
                        .map(|m| format!("{m} ms"))
                        .unwrap_or_else(|| "— ms".to_string());
                    ui.label(
                        RichText::new(rtt_lbl)
                            .size(typo.eyebrow())
                            .monospace()
                            .color(theme.relayed),
                    );
                });
            });
            left.add_space(layout.space_sm());
            dual_telemetry_chart(left, &peer.history_rtt, &peer.history_mbps, theme, settings);
        },
        |right| {
            right.horizontal(|ui| {
                eyebrow(
                    ui,
                    if peer.candidates.len() <= 1 {
                        "Active Path Score"
                    } else {
                        "Path Score Comparison"
                    },
                    theme,
                    settings,
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new("RTT + 5ms/loss%")
                            .size(typo.eyebrow())
                            .monospace()
                            .color(theme.secondary_text),
                    );
                });
            });
            right.add_space(layout.space_sm());
            hairline_card(right, theme, settings, Margin::same(12), |ui| {
                if peer.candidates.is_empty() {
                    ui.label(
                        RichText::new("No active path candidates scored yet.")
                            .size(typo.meta())
                            .color(theme.secondary_text),
                    );
                } else {
                    for (i, cand) in peer.candidates.iter().enumerate() {
                        if i > 0 {
                            ui.add_space(6.0);
                            hairline(ui, true, theme);
                            ui.add_space(6.0);
                        }
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let tone = if cand.active {
                                SemanticTone::Ok
                            } else {
                                SemanticTone::Neutral
                            };
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                            ui.painter()
                                .circle_filled(r.center(), 3.5, tone_color(tone, theme));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&cand.path)
                                        .size(typo.meta())
                                        .monospace()
                                        .strong()
                                        .color(theme.primary_text),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&cand.path);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let score = cand
                                        .score_ms
                                        .map(|s| format!("{s:.0} ms"))
                                        .unwrap_or_else(|| "—".to_string());
                                    ui.label(
                                        RichText::new(score)
                                            .size(typo.meta())
                                            .monospace()
                                            .strong()
                                            .color(theme.primary_text),
                                    );
                                },
                            );
                        });
                    }
                }
            });
        },
    );

    ui.add_space(layout.space_lg());
    hairline(ui, true, theme);
    ui.add_space(layout.space_md());

    // 3-Column Architectural Footer (Overlay IPv6 | CGNAT IPv4 · DNS | Exit Node Allowed/Strict)
    ui.columns(3, |cols| {
        identity_cell(
            &mut cols[0],
            "Overlay IPv6",
            &peer.overlay_ipv6,
            theme,
            settings,
        );
        identity_cell(
            &mut cols[1],
            "CGNAT IPv4 · DNS",
            &format!("{} · {}", peer.cgnat_ipv4, peer.fqdn),
            theme,
            settings,
        );
        cols[2].horizontal(|ui| {
            ui.vertical(|ui| {
                eyebrow(ui, "Exit Node", theme, settings);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(if peer.can_exit {
                        "Client 0/0 · needs exit NAT"
                    } else {
                        "src_ip == peer only"
                    })
                    .size(typo.ui_body())
                    .color(theme.primary_text),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let pill_resp = semantic_pill(
                    ui,
                    if peer.can_exit { "Allowed" } else { "Strict" },
                    if peer.can_exit {
                        SemanticTone::Ok
                    } else {
                        SemanticTone::Neutral
                    },
                    false,
                    theme,
                    settings,
                )
                .interact(Sense::click());
                if pill_resp.clicked() {
                    backend.send(BackendCommand::SetPeerExitAllowed {
                        peer_id: peer.id.clone(),
                        allowed: !peer.can_exit,
                    });
                }
            });
        });
    });
}

fn stat_cell(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    sub: &str,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let typo = settings.typography();
    eyebrow(ui, label, theme, settings);
    ui.add_space(4.0);
    ui.label(
        RichText::new(value)
            .size(typo.body_row())
            .monospace()
            .strong()
            .color(theme.primary_text),
    );
    ui.label(
        RichText::new(sub)
            .size(typo.eyebrow())
            .monospace()
            .color(theme.secondary_text),
    );
}

// MARK: - 2. Relays View

pub fn show_relays_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    // Header + Next DNS refresh countdown + Restore Defaults
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Relays")
                    .size(typo.section_title())
                    .strong()
                    .color(theme.primary_text),
            );
            ui.label(
                RichText::new(
                    "DNS pools refresh automatically. Peer-scoped relays never learn unrelated peers.",
                )
                .size(typo.ui_body())
                .color(theme.secondary_text),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            if secondary_button(
                ui,
                "Restore Defaults",
                true,
                ControlSize::Compact,
                theme,
                settings,
            )
            .on_hover_text("Restore default mesh.normacore.dev:443 UDP and TCP relays")
            .clicked()
            {
                backend.send(BackendCommand::RestoreDefaultRelays);
            }
            ui.label(
                RichText::new(format!("Next DNS refresh in {}s", snap.metrics.dns_refresh_in_sec))
                    .size(typo.meta())
                    .monospace()
                    .color(theme.secondary_text),
            );
        });
    });

    ui.add_space(layout.space_lg());

    // 3-Column Hairline Capacity / Pool Strip with vertical hairlines (matching RelaysView.capacityStrip)
    let total = snap.metrics.relays_total;
    let resolved_ip_count: usize = snap.relays.iter().map(|r| r.resolved_endpoints.len()).sum();
    let pool_subline = if resolved_ip_count > 0 {
        format!(
            "{total} {} · {resolved_ip_count} {}",
            if total == 1 { "endpoint" } else { "endpoints" },
            if resolved_ip_count == 1 { "IP" } else { "IPs" }
        )
    } else {
        format!(
            "{total} {}",
            if total == 1 { "endpoint" } else { "endpoints" }
        )
    };
    let healthy = snap.metrics.healthy_relays;
    let frac = if total > 0 {
        healthy as f64 / total as f64
    } else {
        0.0
    };
    let udp_cap = snap.metrics.per_peer_udp_relay_cap.max(4);
    let tcp_cap = snap.metrics.per_peer_tcp_relay_cap.max(2);

    three_column_strip(
        ui,
        theme,
        settings,
        |c0| {
            c0.label(
                RichText::new("Configured Pool")
                    .size(typo.ui_body())
                    .color(theme.secondary_text),
            );
            c0.add_space(4.0);
            c0.label(
                RichText::new(format!(
                    "{} UDP · {} TCP",
                    snap.metrics.configured_udp_relays, snap.metrics.configured_tcp_relays
                ))
                .size(typo.body_row())
                .monospace()
                .strong()
                .color(theme.primary_text),
            );
            c0.label(
                RichText::new(pool_subline)
                    .size(typo.eyebrow())
                    .monospace()
                    .color(theme.secondary_text),
            );
        },
        |c1| {
            c1.label(
                RichText::new("Healthy Relays")
                    .size(typo.ui_body())
                    .color(theme.secondary_text),
            );
            c1.add_space(4.0);
            c1.label(
                RichText::new(format!("{healthy} / {total} reachable"))
                    .size(typo.body_row())
                    .monospace()
                    .strong()
                    .color(theme.primary_text),
            );
            c1.add_space(8.0);
            progress_bar(
                c1,
                frac,
                if healthy > 0 { theme.ok } else { theme.neutral },
                theme,
            );
        },
        |c2| {
            c2.label(
                RichText::new("Split DNS & Caps")
                    .size(typo.ui_body())
                    .color(theme.secondary_text),
            );
            c2.add_space(4.0);
            c2.label(
                RichText::new(format!(
                    "{} *.mesh answered",
                    snap.metrics.dns_queries_answered
                ))
                .size(typo.body_row())
                .monospace()
                .strong()
                .color(theme.primary_text),
            );
            c2.label(
                RichText::new(format!("{udp_cap} UDP · {tcp_cap} TCP cap"))
                    .size(typo.eyebrow())
                    .monospace()
                    .color(theme.secondary_text),
            );
        },
    );

    ui.add_space(layout.space_lg());

    // Clean Inline Add Relay Bar — TextEdit, ComboBox, and Add Relay ALL locked to 34px Standard
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.spacing_mut().interact_size.y = layout.control_height();
        ui.spacing_mut().button_padding = Vec2::new(10.0, 0.0);
        let input_w = (ui.available_width() - 246.0).max(200.0);
        let resp = styled_text_input(
            ui,
            &mut view.new_relay_input,
            input_w,
            ControlSize::Standard,
            "mesh.normacore.dev:443",
            true,
            theme,
            settings,
        );
        egui::ComboBox::from_id_salt("relay_proto_picker")
            .selected_text(
                RichText::new(if view.new_relay_is_tcp {
                    "TCP/443"
                } else {
                    "UDP"
                })
                .size(typo.ui_body())
                .color(theme.primary_text),
            )
            .width(102.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut view.new_relay_is_tcp, false, "UDP");
                ui.selectable_value(&mut view.new_relay_is_tcp, true, "TCP/443");
            });
        let can_add = !view.new_relay_input.trim().is_empty();
        let submit = (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            || primary_button(
                ui,
                "Add Relay",
                can_add,
                ControlSize::Standard,
                false,
                theme,
                settings,
            )
            .clicked();
        if submit && can_add {
            backend.send(BackendCommand::AddRelay {
                address: view.new_relay_input.trim().to_string(),
                is_tcp: view.new_relay_is_tcp,
            });
            view.new_relay_input.clear();
        }
    });

    ui.add_space(layout.space_lg());

    // Hairline Relays Table — deterministic left-to-right columns so Endpoint, Scope, RTT, and Action never overlap
    hairline_card(ui, theme, settings, Margin::ZERO, |ui| {
        let table_inner_w = (ui.available_width() - 32.0).max(520.0);
        let col_gap = 10.0_f32;
        let action_w = 80.0_f32;
        let rtt_w = 96.0_f32;
        let scope_w = 172.0_f32;
        let endpoint_w = (table_inner_w - action_w - rtt_w - scope_w - col_gap * 3.0).max(180.0);

        egui::Frame::new()
            .fill(theme.table_header_bg)
            .corner_radius(CornerRadius {
                nw: layout.table_radius(),
                ne: layout.table_radius(),
                sw: 0,
                se: 0,
            })
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = col_gap;
                    ui.allocate_ui(Vec2::new(endpoint_w, 18.0), |ui| {
                        ui.set_min_width(endpoint_w);
                        ui.set_max_width(endpoint_w);
                        eyebrow(ui, "Endpoint", theme, settings);
                    });
                    ui.allocate_ui(Vec2::new(scope_w, 18.0), |ui| {
                        ui.set_min_width(scope_w);
                        ui.set_max_width(scope_w);
                        eyebrow(ui, "Scope", theme, settings);
                    });
                    ui.allocate_ui(Vec2::new(rtt_w, 18.0), |ui| {
                        ui.set_min_width(rtt_w);
                        ui.set_max_width(rtt_w);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            eyebrow(ui, "RTT / Loss", theme, settings);
                        });
                    });
                    ui.allocate_ui(Vec2::new(action_w, 18.0), |ui| {
                        ui.set_min_width(action_w);
                        ui.set_max_width(action_w);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            eyebrow(ui, "Action", theme, settings);
                        });
                    });
                });
            });

        hairline(ui, false, theme);

        if snap.relays.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(layout.space_lg());
                ui.label(
                    RichText::new("No relays configured.")
                        .size(typo.ui_body())
                        .color(theme.secondary_text),
                );
                ui.add_space(layout.space_lg());
            });
        } else {
            for (idx, relay) in snap.relays.iter().enumerate() {
                if idx > 0 {
                    hairline(ui, true, theme);
                }
                let relay_key = format!("{}-{}", relay.proto, relay.addr);
                let multi_ip = relay.resolved_endpoints.len() > 1;
                let expanded = multi_ip && !view.collapsed_relays.contains(&relay_key);
                let healthy_ips = relay
                    .resolved_endpoints
                    .iter()
                    .filter(|ep| ep.status.eq_ignore_ascii_case("healthy"))
                    .count();

                egui::Frame::new()
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = col_gap;

                            // Column 1: Endpoint (hostname + proto on line 1; multi-IP toggle or IP text on line 2)
                            ui.allocate_ui(Vec2::new(endpoint_w, 0.0), |ui| {
                                ui.set_min_width(endpoint_w);
                                ui.set_max_width(endpoint_w);
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    let (dot, _) = ui
                                        .allocate_exact_size(Vec2::new(9.0, 22.0), Sense::hover());
                                    ui.painter().circle_filled(
                                        dot.center(),
                                        4.0,
                                        tone_color(parse_tone(&relay.status), theme),
                                    );
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 8.0;
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&relay.addr)
                                                        .size(typo.ui_body())
                                                        .monospace()
                                                        .strong()
                                                        .color(theme.primary_text),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&relay.addr);
                                            semantic_pill(
                                                ui,
                                                &relay.proto,
                                                if relay.proto.eq_ignore_ascii_case("tcp") {
                                                    SemanticTone::Warn
                                                } else {
                                                    SemanticTone::Primary
                                                },
                                                false,
                                                theme,
                                                settings,
                                            );
                                        });
                                        if multi_ip {
                                            let badge = format!(
                                                "{healthy_ips}/{} IPs {}",
                                                relay.resolved_endpoints.len(),
                                                if expanded { "[-]" } else { "[+]" }
                                            );
                                            let tone =
                                                if healthy_ips == relay.resolved_endpoints.len() {
                                                    SemanticTone::Ok
                                                } else if healthy_ips > 0 {
                                                    SemanticTone::Warn
                                                } else {
                                                    SemanticTone::Error
                                                };
                                            let resp = semantic_pill(
                                                ui, &badge, tone, false, theme, settings,
                                            )
                                            .interact(Sense::click())
                                            .on_hover_text(
                                                "Click to expand or collapse resolved IPs",
                                            );
                                            if resp.clicked() {
                                                if expanded {
                                                    view.collapsed_relays.insert(relay_key.clone());
                                                } else {
                                                    view.collapsed_relays.remove(&relay_key);
                                                }
                                            }
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(if relay.ips.is_empty() {
                                                        "resolving…"
                                                    } else {
                                                        &relay.ips
                                                    })
                                                    .size(typo.eyebrow())
                                                    .monospace()
                                                    .color(theme.secondary_text),
                                                )
                                                .truncate(),
                                            );
                                        }
                                    });
                                });
                            });

                            // Column 2: Scope
                            ui.allocate_ui(Vec2::new(scope_w, 34.0), |ui| {
                                ui.set_min_width(scope_w);
                                ui.set_max_width(scope_w);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&relay.scope)
                                            .size(typo.ui_body())
                                            .color(theme.secondary_text),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&relay.scope);
                            });

                            // Column 3: RTT / Loss
                            ui.allocate_ui(Vec2::new(rtt_w, 34.0), |ui| {
                                ui.set_min_width(rtt_w);
                                ui.set_max_width(rtt_w);
                                ui.with_layout(egui::Layout::top_down(egui::Align::RIGHT), |ui| {
                                    let degraded = relay.status.eq_ignore_ascii_case("degraded");
                                    let rtt = if degraded {
                                        "Degraded".to_string()
                                    } else {
                                        relay
                                            .rtt_ms
                                            .map(|m| format!("{m} ms"))
                                            .unwrap_or_else(|| "probing…".to_string())
                                    };
                                    ui.label(
                                        RichText::new(rtt)
                                            .size(typo.ui_body())
                                            .monospace()
                                            .strong()
                                            .color(if degraded {
                                                theme.error
                                            } else {
                                                theme.primary_text
                                            }),
                                    );
                                    ui.label(
                                        RichText::new(format!("{:.1}% loss", relay.loss_pct))
                                            .size(typo.eyebrow())
                                            .monospace()
                                            .color(theme.secondary_text),
                                    );
                                });
                            });

                            // Column 4: Action
                            ui.allocate_ui(Vec2::new(action_w, 28.0), |ui| {
                                ui.set_min_width(action_w);
                                ui.set_max_width(action_w);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if secondary_button(
                                            ui,
                                            "Remove",
                                            true,
                                            ControlSize::Compact,
                                            theme,
                                            settings,
                                        )
                                        .clicked()
                                        {
                                            backend.send(BackendCommand::RemoveRelay {
                                                address: relay.addr.clone(),
                                                is_tcp: relay.proto.eq_ignore_ascii_case("tcp"),
                                            });
                                        }
                                    },
                                );
                            });
                        });

                        // Per-IP breakdown aligned to the exact same column tracks
                        if expanded {
                            ui.add_space(8.0);
                            let ip_left_w = endpoint_w + col_gap + scope_w;
                            for ep in &relay.resolved_endpoints {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = col_gap;
                                    ui.allocate_ui(Vec2::new(ip_left_w, 22.0), |ui| {
                                        ui.set_min_width(ip_left_w);
                                        ui.set_max_width(ip_left_w);
                                        ui.horizontal(|ui| {
                                            ui.add_space(20.0);
                                            let ep_tone =
                                                match ep.status.to_ascii_lowercase().as_str() {
                                                    "healthy" => SemanticTone::Ok,
                                                    "pending" => SemanticTone::Warn,
                                                    _ => SemanticTone::Error,
                                                };
                                            let (ep_dot, _) = ui.allocate_exact_size(
                                                Vec2::splat(7.0),
                                                Sense::hover(),
                                            );
                                            ui.painter().circle_filled(
                                                ep_dot.center(),
                                                3.0,
                                                tone_color(ep_tone, theme),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(&ep.ip)
                                                    .size(typo.meta())
                                                    .monospace()
                                                    .color(theme.primary_text),
                                            );
                                            let fam = if ep.family.eq_ignore_ascii_case("v6") {
                                                "IPv6"
                                            } else {
                                                "IPv4"
                                            };
                                            semantic_pill(
                                                ui,
                                                fam,
                                                SemanticTone::Neutral,
                                                false,
                                                theme,
                                                settings,
                                            );
                                            if ep.live {
                                                semantic_pill(
                                                    ui,
                                                    "Active",
                                                    SemanticTone::Ok,
                                                    false,
                                                    theme,
                                                    settings,
                                                );
                                            }
                                        });
                                    });

                                    ui.allocate_ui(Vec2::new(rtt_w, 22.0), |ui| {
                                        ui.set_min_width(rtt_w);
                                        ui.set_max_width(rtt_w);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let (lbl, col) =
                                                    match (ep.status.as_str(), ep.rtt_ms) {
                                                        ("healthy", Some(ms)) => {
                                                            (format!("{ms} ms"), theme.primary_text)
                                                        }
                                                        ("healthy", None) => {
                                                            ("Active".to_string(), theme.ok)
                                                        }
                                                        ("pending", _) => (
                                                            "probing…".to_string(),
                                                            theme.secondary_text,
                                                        ),
                                                        _ => {
                                                            ("Unreachable".to_string(), theme.error)
                                                        }
                                                    };
                                                ui.label(
                                                    RichText::new(lbl)
                                                        .size(typo.meta())
                                                        .monospace()
                                                        .color(col),
                                                );
                                            },
                                        );
                                    });

                                    ui.allocate_exact_size(
                                        Vec2::new(action_w, 1.0),
                                        Sense::hover(),
                                    );
                                });
                                ui.add_space(2.0);
                            }
                        }
                    });
            }
        }
    });
}

// MARK: - 3. Pair & Share View (Share Left, Import Right — exact macOS parity)

pub fn show_pair_share_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    ui.label(
        RichText::new("Pair & Share")
            .size(typo.section_title())
            .strong()
            .color(theme.primary_text),
    );
    ui.label(
        RichText::new(format!(
            "Permanent private pairing ({}) without invite slots. Query secrets are redacted from diagnostics.",
            if snap.version.is_empty() {
                env!("CARGO_PKG_VERSION")
            } else {
                snap.version.as_str()
            }
        ))
        .size(typo.ui_body())
        .color(theme.secondary_text),
    );
    ui.add_space(layout.space_xl());

    two_column_split(
        ui,
        layout.column_gutter(),
        |left| {
            // LEFT: Share This Host
            left.horizontal(|ui| {
                ui.set_min_height(24.0);
                eyebrow(ui, "Share This Host", theme, settings);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    semantic_pill(ui, "ML-DSA-65", SemanticTone::Ok, false, theme, settings);
                });
            });
            left.add_space(layout.space_sm());
            hairline(left, true, theme);
            left.add_space(layout.space_lg());

            let share_str = state.share_uri.as_deref().unwrap_or("");
            left.horizontal_top(|ui| {
                view.qr_cache.show(ui, share_str, theme, settings);
                ui.add_space(layout.space_md());
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    let mut changed = false;
                    changed |= ui
                        .checkbox(
                            &mut view.share_permanent_private,
                            "Permanent private address",
                        )
                        .changed();
                    changed |= ui
                        .checkbox(&mut view.share_include_relays, "Embed operator relays")
                        .changed();
                    changed |= ui
                        .add_enabled(
                            !snap.relay_only,
                            egui::Checkbox::new(
                                &mut view.share_include_direct,
                                "Include direct LAN hint",
                            ),
                        )
                        .changed();

                    if changed {
                        backend.send(BackendCommand::RefreshShareUri {
                            permanent_private: view.share_permanent_private,
                            include_relays: view.share_include_relays,
                            include_direct: view.share_include_direct && !snap.relay_only,
                        });
                    }
                });
            });

            left.add_space(layout.space_lg());
            let mut display_uri = if share_str.is_empty() {
                "Starting live mesh engine…".to_string()
            } else {
                share_str.to_string()
            };
            egui::ScrollArea::vertical()
                .id_salt("share_uri_scroll")
                .max_height(92.0)
                .show(left, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut display_uri)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(egui::TextStyle::Monospace)
                            .interactive(false),
                    );
                });

            left.add_space(layout.space_md());
            copy_button(
                left,
                "Copy Pairing URI",
                share_str,
                &mut view.copied_share_at,
                true,
                ControlSize::Standard,
                true,
                theme,
                settings,
            );
        },
        |right| {
            // RIGHT: Add Peer by URI
            right.horizontal(|ui| {
                ui.set_min_height(24.0);
                eyebrow(ui, "Add Peer by URI", theme, settings);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new("Rust URI parser")
                            .size(typo.meta())
                            .color(theme.secondary_text),
                    );
                });
            });
            right.add_space(layout.space_sm());
            hairline(right, true, theme);
            right.add_space(layout.space_lg());

            right.add(
                TextEdit::multiline(&mut view.pair_uri_input)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Paste peer ncmesh:// URI…"),
            );

            // Stateless cached redacted preview (re-parsed only on edit)
            if view.cached_preview_raw != view.pair_uri_input {
                view.cached_preview_raw = view.pair_uri_input.clone();
                let trimmed = view.pair_uri_input.trim();
                if trimmed.is_empty() || trimmed.len() > settings.runtime().max_uri_input_bytes() {
                    view.cached_preview = None;
                } else {
                    view.cached_preview = Some(UriPreview::parse(trimmed, &VpnSettings::default()));
                }
            }

            right.add_space(layout.space_md());
            hairline(right, true, theme);
            right.add_space(layout.space_md());

            if view.pair_uri_input.trim().is_empty() {
                right.label(
                    RichText::new(
                        "Paste a peer's ncmesh:// URI to inspect its derived overlay IPv6, CGNAT IPv4, short ID, and relay hints.",
                    )
                    .size(typo.ui_body())
                    .color(theme.secondary_text),
                );
            } else if let Some(ref preview) = view.cached_preview {
                if !preview.valid {
                    right.label(
                        RichText::new(
                            preview
                                .error
                                .as_deref()
                                .unwrap_or("Must start with ncmesh://"),
                        )
                        .size(typo.ui_body())
                        .strong()
                        .color(theme.error),
                    );
                } else {
                    if let Some(ref name) = preview.peer_name {
                        preview_row(
                            right,
                            "Peer Name",
                            name,
                            true,
                            theme.primary_text,
                            theme,
                            settings,
                        );
                    }
                    if let Some(ref short_id) = preview.short_id {
                        preview_row(
                            right,
                            "Short ID",
                            short_id,
                            true,
                            theme.primary_text,
                            theme,
                            settings,
                        );
                    }
                    if let Some(ref v6) = preview.overlay_ipv6 {
                        preview_row(
                            right,
                            "Overlay IPv6",
                            v6,
                            true,
                            theme.primary_text,
                            theme,
                            settings,
                        );
                        if snap.overlay_ipv6_shifted {
                            right.label(
                                RichText::new(format!(
                                    "Auto-mapped to {} on import",
                                    snap.overlay_ipv6_prefix
                                ))
                                .size(typo.eyebrow())
                                .color(theme.secondary_text),
                            );
                        }
                    }
                    let ipv4_unavailable =
                        snap.cgnat_ipv4_prefix.eq_ignore_ascii_case("unavailable");
                    if ipv4_unavailable {
                        preview_row(
                            right,
                            "CGNAT IPv4",
                            "IPv6-only on this host",
                            false,
                            theme.warn,
                            theme,
                            settings,
                        );
                    } else if !snap.cgnat_ipv4_enabled {
                        preview_row(
                            right,
                            "CGNAT IPv4",
                            "IPv6-only (IPv4 disabled)",
                            false,
                            theme.secondary_text,
                            theme,
                            settings,
                        );
                    } else if let Some(ref v4) = preview.cgnat_ipv4 {
                        preview_row(
                            right,
                            "CGNAT IPv4",
                            v4,
                            true,
                            theme.primary_text,
                            theme,
                            settings,
                        );
                    }
                    preview_row(
                        right,
                        "Pairing",
                        if preview.is_permanent_private {
                            "Permanent Private"
                        } else {
                            "Public NodeId"
                        },
                        false,
                        theme.primary_text,
                        theme,
                        settings,
                    );
                    if let Some(ref relay) = preview.embedded_relay {
                        preview_row(
                            right,
                            "Embedded Relay",
                            relay,
                            true,
                            theme.primary_text,
                            theme,
                            settings,
                        );
                    }
                    preview_row(
                        right,
                        "Logs",
                        if preview.has_query_params {
                            "?query auto-redacted"
                        } else {
                            "Clean URI"
                        },
                        false,
                        theme.ok,
                        theme,
                        settings,
                    );
                }
            }

            right.add_space(layout.space_md());
            hairline(right, true, theme);
            right.add_space(layout.space_md());

            let can_pair = view.cached_preview.as_ref().is_some_and(|p| p.valid);
            if primary_button(
                right,
                "Pair & Connect",
                can_pair,
                ControlSize::Standard,
                true,
                theme,
                settings,
            )
            .clicked()
            {
                backend.send(BackendCommand::PairUri(
                    view.pair_uri_input.trim().to_string(),
                ));
                view.pair_uri_input.clear();
                view.cached_preview_raw.clear();
                view.cached_preview = None;
            }
        },
    );
}

fn preview_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    mono: bool,
    value_color: Color32,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let typo = settings.typography();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .size(typo.ui_body())
                .color(theme.secondary_text),
        );
        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mut rt = RichText::new(value).size(typo.ui_body()).color(value_color);
            if mono {
                rt = rt.monospace().strong();
            }
            ui.add(egui::Label::new(rt).truncate()).on_hover_text(value);
        });
    });
    ui.add_space(4.0);
}

// MARK: - 4. Live Events View (Segmented Filter + Hairline Rows)

pub fn show_events_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Live Events")
                    .size(typo.section_title())
                    .strong()
                    .color(theme.primary_text),
            );
            ui.label(
                RichText::new(
                    "Streamed via MeshService::start_observed (isolated from data bursts).",
                )
                .size(typo.ui_body())
                .color(theme.secondary_text),
            );
        });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            segmented_control(
                ui,
                &mut view.event_filter,
                &[
                    (EventFilter::All, "All"),
                    (EventFilter::Route, "Routes"),
                    (EventFilter::Security, "Security"),
                ],
                theme,
                settings,
            );
        });
    });

    ui.add_space(layout.space_lg());
    hairline(ui, false, theme);

    let filtered: Vec<_> = state
        .snapshot
        .events
        .iter()
        .filter(|ev| match view.event_filter {
            EventFilter::All => true,
            EventFilter::Route => ev.kind == "route",
            EventFilter::Security => ev.kind == "security",
        })
        .collect();

    if filtered.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(layout.space_xl());
            ui.label(
                RichText::new(format!(
                    "No events matching \"{}\".",
                    view.event_filter.label()
                ))
                .size(typo.ui_body())
                .color(theme.secondary_text),
            );
            ui.add_space(layout.space_xl());
        });
    } else {
        for (idx, ev) in filtered.iter().enumerate() {
            if idx > 0 {
                hairline(ui, true, theme);
            }
            egui::Frame::new()
                .inner_margin(Margin::symmetric(0, 14))
                .show(ui, |ui| {
                    let avail = ui.available_width().max(320.0);
                    let dot_w = 8.0_f32;
                    let dot_gap = 10.0_f32;
                    let ts_gap = 12.0_f32;
                    let ts_w = 82.0_f32;
                    let body_w = (avail - dot_w - dot_gap - ts_gap - ts_w).max(180.0);
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        let (dot, _) =
                            ui.allocate_exact_size(Vec2::new(dot_w, 22.0), Sense::hover());
                        ui.painter().circle_filled(
                            dot.center(),
                            4.0,
                            tone_color(parse_tone(&ev.tone), theme),
                        );
                        ui.add_space(dot_gap);
                        ui.allocate_ui_with_layout(
                            Vec2::new(body_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_min_width(body_w);
                                ui.set_max_width(body_w);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.label(
                                        RichText::new(&ev.title)
                                            .size(typo.body_row())
                                            .strong()
                                            .color(theme.primary_text),
                                    );
                                    let kind_lbl = if ev.kind == "security" {
                                        "Security"
                                    } else {
                                        "Route"
                                    };
                                    semantic_pill(
                                        ui,
                                        kind_lbl,
                                        if ev.kind == "security" {
                                            SemanticTone::Primary
                                        } else {
                                            SemanticTone::Neutral
                                        },
                                        false,
                                        theme,
                                        settings,
                                    );
                                });
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&ev.detail)
                                            .size(typo.ui_body())
                                            .color(theme.secondary_text),
                                    )
                                    .wrap(),
                                );
                            },
                        );
                        ui.add_space(ts_gap);
                        ui.allocate_ui_with_layout(
                            Vec2::new(ts_w, 22.0),
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(ts_w);
                                ui.set_max_width(ts_w);
                                ui.label(
                                    RichText::new(&ev.ts)
                                        .size(typo.meta())
                                        .monospace()
                                        .color(theme.secondary_text),
                                );
                            },
                        );
                    });
                });
        }
    }
    hairline(ui, false, theme);
}

// MARK: - 5. Tunnel & Security View (2-Column Hairline Spec Lists)

pub fn show_tunnel_security_view(
    ui: &mut egui::Ui,
    state: &BackendState,
    view: &mut UiViewState,
    backend: &BackendHandle,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let layout = settings.layout();
    let typo = settings.typography();
    let snap = &state.snapshot;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Tunnel & Security")
                    .size(typo.section_title())
                    .strong()
                    .color(theme.primary_text),
            );
            ui.label(
                RichText::new(match state.mode {
                    RuntimeMode::Daemon => format!(
                        "Linux Netlink /dev/net/tun via ncmesh-vpnd ({})",
                        state.daemon_socket_path
                    ),
                    RuntimeMode::LiveLocal => format!(
                        "In-process ncmesh {} MeshService + vpn-core/settings.rs",
                        if snap.version.is_empty() {
                            env!("CARGO_PKG_VERSION")
                        } else {
                            snap.version.as_str()
                        }
                    ),
                })
                .size(typo.ui_body())
                .color(theme.secondary_text),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if secondary_button(
                ui,
                "Refresh Diagnostics",
                true,
                ControlSize::Compact,
                theme,
                settings,
            )
            .clicked()
            {
                backend.send(BackendCommand::RefreshDiagnostics);
            }
        });
    });

    ui.add_space(layout.space_xl());

    two_column_split(
        ui,
        layout.column_gutter(),
        |left| {
            // Left: L3 Overlay Tunnel
            eyebrow(left, "L3 Overlay Tunnel", theme, settings);
            left.add_space(layout.space_sm());
            hairline(left, true, theme);

            spec_row(
                left,
                "Interface",
                &state.active_interface_summary(),
                theme,
                settings,
            );
            spec_row(left, "UDP Socket", &snap.local.listen_addr, theme, settings);
            spec_row(
                left,
                "Overlay Subnet",
                &snap.overlay_ipv6_prefix,
                theme,
                settings,
            );
            if let Some(ref reason) = snap.overlay_ipv6_shift_reason {
                left.add_space(6.0);
                semantic_pill(left, reason, SemanticTone::Warn, false, theme, settings);
                left.add_space(4.0);
            }
            spec_row(
                left,
                "IPv4 Overlay",
                &snap.cgnat_ipv4_prefix,
                theme,
                settings,
            );
            if let Some(ref reason) = snap.cgnat_ipv4_shift_reason {
                left.add_space(6.0);
                semantic_pill(left, reason, SemanticTone::Warn, false, theme, settings);
                left.add_space(4.0);
            }
            spec_row(
                left,
                "Route Probe",
                &snap.address_space_probe_source,
                theme,
                settings,
            );
            spec_row(
                left,
                "Tunnel MTU",
                &format!("{} B (1–2 chunks)", snap.mtu),
                theme,
                settings,
            );

            left.add_space(layout.space_md());
            let mut split_dns = snap.split_dns_enabled;
            if left
                .checkbox(
                    &mut split_dns,
                    format!("Split DNS (*.mesh @ {})", snap.overlay_ipv6_dns),
                )
                .changed()
            {
                backend.send(BackendCommand::SetSplitDns(split_dns));
            }
            left.add_space(6.0);
            let mut cgnat = snap.cgnat_ipv4_enabled;
            if left
                .checkbox(&mut cgnat, "Enable IPv4 overlay mapping")
                .changed()
            {
                backend.send(BackendCommand::SetCgnatIpv4(cgnat));
            }
            left.add_space(6.0);
            let mut relay_only = snap.relay_only;
            if left
                .checkbox(
                    &mut relay_only,
                    "Relay-only privacy mode (no direct UDP probes)",
                )
                .changed()
            {
                backend.send(BackendCommand::SetRelayOnly(relay_only));
            }
            left.add_space(6.0);
            let mut community_relays = snap.community_relays_enabled;
            if left
                .checkbox(
                    &mut community_relays,
                    "Discover community/volunteer edge relays (opt-in)",
                )
                .changed()
            {
                backend.send(BackendCommand::SetCommunityRelaysEnabled(community_relays));
            }
        },
        |right| {
            // Right: Security & Coexistence
            eyebrow(right, "Security & Coexistence", theme, settings);
            right.add_space(layout.space_sm());
            hairline(right, true, theme);

            spec_row(
                right,
                "Handshake",
                "ML-KEM-768 + ML-DSA-65 (SHA-384)",
                theme,
                settings,
            );
            spec_row(
                right,
                "Record Cipher",
                "ChaCha20-Poly1305 (E2E)",
                theme,
                settings,
            );
            spec_row(
                right,
                "Cover Shaping",
                "QUIC (UDP) / TLS 1.3 (TCP)",
                theme,
                settings,
            );
            spec_row(
                right,
                "WAN Discovery",
                "Encrypted ENDPOINT_HINTS",
                theme,
                settings,
            );
            spec_row(
                right,
                "Anti-Spoof Drops",
                &snap.metrics.spoof_drops_total.to_string(),
                theme,
                settings,
            );
            spec_row(
                right,
                "TX / RX Queue Drops",
                &format!(
                    "{} / {}",
                    snap.metrics.tx_queue_drops_total, snap.metrics.rx_queue_drops_total
                ),
                theme,
                settings,
            );
            spec_row(
                right,
                "Underlay Bypasses",
                &format!("{} IP(s)", snap.underlay_excluded_ips.len()),
                theme,
                settings,
            );

            if !snap.address_space_conflicts.is_empty() {
                right.add_space(layout.space_md());
                eyebrow(right, "Detected Prefix Conflicts", theme, settings);
                right.add_space(4.0);
                for c in &snap.address_space_conflicts {
                    right.label(
                        RichText::new(format!("• {c}"))
                            .size(typo.eyebrow())
                            .color(theme.warn),
                    );
                }
            }
        },
    );

    ui.add_space(layout.space_xl());

    // Redacted Diagnostics Bundle
    ui.horizontal(|ui| {
        eyebrow(ui, "Redacted Diagnostics (Zero Secrets)", theme, settings);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            copy_button(
                ui,
                "Copy Diagnostics",
                &state.diagnostics_text,
                &mut view.copied_diag_at,
                false,
                ControlSize::Compact,
                false,
                theme,
                settings,
            );
        });
    });
    ui.add_space(layout.space_sm());
    hairline_card(ui, theme, settings, Margin::same(12), |ui| {
        let mut diag = state.diagnostics_text.clone();
        egui::ScrollArea::vertical()
            .id_salt("diagnostics_scroll")
            .max_height(190.0)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut diag)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace)
                        .interactive(false),
                );
            });
    });
}

fn spec_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    theme: ThemeColors,
    settings: &DesktopUiSettings,
) {
    let typo = settings.typography();
    let display = if value.is_empty() { "—" } else { value };
    ui.add_space(9.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(label)
                .size(typo.ui_body())
                .color(theme.secondary_text),
        );
        ui.add_space(8.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(display)
                        .size(typo.ui_body())
                        .monospace()
                        .strong()
                        .color(theme.primary_text),
                )
                .truncate(),
            )
            .on_hover_text(display);
        });
    });
    ui.add_space(9.0);
    hairline(ui, true, theme);
}
