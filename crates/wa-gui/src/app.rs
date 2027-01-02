use crate::qr_tex::{build_qr_texture, load_circular_avatar_texture, load_image_texture};
use chrono::{DateTime, Local, TimeZone};
use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText,
    ScrollArea, Sense, Stroke, TextureHandle, Vec2,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use wa_client::{ClientCommand, ClientEvent, ConnectionState, UiMessage, WaClientHandle};
use wa_store::{ChatSummary, MessageStatus};

const MAX_MEDIA_TEXTURES: usize = 32;
const MAX_AVATAR_TEXTURES: usize = 96;

// WhatsApp Web Dark Mode Palette
const BG_RAIL: Color32 = Color32::from_rgb(32, 44, 51);
const BG_SIDEBAR: Color32 = Color32::from_rgb(17, 27, 33);
const BG_HEADER: Color32 = Color32::from_rgb(32, 44, 51);
const BG_INPUT: Color32 = Color32::from_rgb(42, 57, 66);
const BG_CHAT_CANVAS: Color32 = Color32::from_rgb(11, 20, 26);
const BG_BUBBLE_OUT: Color32 = Color32::from_rgb(0, 92, 75);
const BG_BUBBLE_IN: Color32 = Color32::from_rgb(32, 44, 51);
const BG_ROW_SELECTED: Color32 = Color32::from_rgb(42, 57, 66);
const BG_DIVIDER: Color32 = Color32::from_rgb(34, 46, 53);
const BG_DATE_PILL: Color32 = Color32::from_rgb(24, 34, 41);
const ACCENT_GREEN: Color32 = Color32::from_rgb(0, 168, 132);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(233, 237, 239);
const TEXT_MUTED: Color32 = Color32::from_rgb(134, 150, 160);
const TICK_READ: Color32 = Color32::from_rgb(83, 189, 235);
const AVATAR_DEFAULT_BG: Color32 = Color32::from_rgb(98, 113, 122);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatFilter {
    All,
    Unread,
    Groups,
}

pub struct WaGuiApp {
    rt: tokio::runtime::Handle,
    handle: WaClientHandle,
    event_rx: mpsc::UnboundedReceiver<ClientEvent>,
    notifications_enabled: bool,
    page_size: usize,

    conn_state: ConnectionState,
    chats: Vec<ChatSummary>,
    contacts: HashMap<String, String>,
    active_chat_jid: Option<String>,
    messages: Vec<UiMessage>,
    has_more_messages: bool,
    scroll_to_bottom: bool,

    filter: ChatFilter,
    chat_search: String,
    composer: String,
    reply_to_id: Option<String>,
    status_text: String,
    error_banner: Option<String>,

    qr_payload: Option<String>,
    qr_texture: Option<TextureHandle>,

    // Bounded LRU caches for downloaded images and circular profile/group avatars
    media_paths: HashMap<String, PathBuf>,
    media_textures: HashMap<String, TextureHandle>,
    media_lru: VecDeque<String>,

    avatar_textures: HashMap<String, TextureHandle>,
    avatar_lru: VecDeque<String>,
    avatar_requested: HashSet<String>,

    show_new_chat: bool,
    new_chat_input: String,
    show_global_search: bool,
    global_search_query: String,
    global_search_results: Vec<UiMessage>,
    confirm_logout: bool,
}

impl WaGuiApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        rt: tokio::runtime::Handle,
        handle: WaClientHandle,
        event_rx: mpsc::UnboundedReceiver<ClientEvent>,
        notifications_enabled: bool,
        page_size: usize,
    ) -> Self {
        apply_wa_dark_theme(&cc.egui_ctx);

        let mut app = Self {
            rt,
            handle,
            event_rx,
            notifications_enabled,
            page_size,
            conn_state: ConnectionState::Disconnected,
            chats: Vec::new(),
            contacts: HashMap::new(),
            active_chat_jid: None,
            messages: Vec::new(),
            has_more_messages: false,
            scroll_to_bottom: false,
            filter: ChatFilter::All,
            chat_search: String::new(),
            composer: String::new(),
            reply_to_id: None,
            status_text: "Menghubungkan ke WhatsApp...".to_string(),
            error_banner: None,
            qr_payload: None,
            qr_texture: None,
            media_paths: HashMap::new(),
            media_textures: HashMap::new(),
            media_lru: VecDeque::new(),
            avatar_textures: HashMap::new(),
            avatar_lru: VecDeque::new(),
            avatar_requested: HashSet::new(),
            show_new_chat: false,
            new_chat_input: String::new(),
            show_global_search: false,
            global_search_query: String::new(),
            global_search_results: Vec::new(),
            confirm_logout: false,
        };
        app.reload_contacts();
        app.send_cmd(ClientCommand::RefreshChats);
        app.send_cmd(ClientCommand::Connect);
        app
    }

    fn reload_contacts(&mut self) {
        if let Ok(list) = self.handle.store().list_contacts() {
            for c in list {
                if let Some(disp) = c.name.or(c.push_name) {
                    self.contacts.insert(c.jid, disp);
                }
            }
        }
    }

    fn send_cmd(&self, cmd: ClientCommand) {
        let h = self.handle.clone();
        self.rt.spawn(async move {
            let _ = h.send_command(cmd).await;
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                ClientEvent::ConnectionStateChanged(st) => {
                    if matches!(st, ConnectionState::Connected) {
                        self.qr_payload = None;
                        self.qr_texture = None;
                        self.error_banner = None;
                        self.status_text = "Terhubung".to_string();
                    } else if matches!(st, ConnectionState::WaitingForQr) {
                        self.status_text = "Menunggu scan QR...".to_string();
                    } else if let ConnectionState::Reconnecting { attempt, delay_ms } = &st {
                        self.status_text = format!("Menghubungkan ulang #{attempt} ({delay_ms}ms)");
                    }
                    self.conn_state = st;
                }
                ClientEvent::QrCodeUpdated(qr) => {
                    self.qr_texture = build_qr_texture(ctx, &qr);
                    self.qr_payload = Some(qr);
                    self.status_text = "Pindai QR code dari ponsel Anda".to_string();
                }
                ClientEvent::Paired { jid, .. } => {
                    self.qr_payload = None;
                    self.qr_texture = None;
                    self.error_banner = None;
                    self.status_text = format!("Tertaut sebagai {jid}");
                }
                ClientEvent::ChatListUpdated(chats) => {
                    self.chats = chats;
                    self.reload_contacts();
                    if let Some(active) = &self.active_chat_jid
                        && self.messages.is_empty()
                    {
                        self.send_cmd(ClientCommand::FetchMessages {
                            chat_jid: active.clone(),
                            before_timestamp: None,
                            limit: self.page_size,
                        });
                    }
                }
                ClientEvent::MessagesPage {
                    chat_jid,
                    messages,
                    has_more,
                    prepended,
                } => {
                    if self.active_chat_jid.as_deref() == Some(&chat_jid) {
                        self.has_more_messages = has_more;
                        if prepended {
                            let mut combined = messages;
                            combined.append(&mut self.messages);
                            self.messages = combined;
                        } else {
                            self.messages = messages;
                            self.scroll_to_bottom = true;
                        }
                        self.preload_known_media(ctx);
                    }
                }
                ClientEvent::MessageReceived(msg) => {
                    self.error_banner = None;
                    if !msg.from_me && self.notifications_enabled {
                        let now = chrono::Utc::now().timestamp();
                        let muted = self
                            .chats
                            .iter()
                            .find(|c| c.jid == msg.chat_jid)
                            .is_some_and(|c| c.muted_until > now);
                        if !muted {
                            let sender = self
                                .contacts
                                .get(&msg.sender_jid)
                                .map(String::as_str)
                                .unwrap_or(&msg.sender_jid);
                            send_desktop_notification(sender, &msg.body);
                        }
                    }
                    if self.active_chat_jid.as_deref() == Some(&msg.chat_jid)
                        && !self.messages.iter().any(|m| m.id == msg.id)
                    {
                        self.messages.push(msg);
                        if self.messages.len() > self.page_size * 3 {
                            let excess = self.messages.len() - self.page_size * 2;
                            self.messages.drain(..excess);
                            self.has_more_messages = true;
                        }
                        self.scroll_to_bottom = true;
                    }
                }
                ClientEvent::MessageAckUpdated { msg_id, status } => {
                    if let Some(m) = self.messages.iter_mut().find(|m| m.id == msg_id) {
                        m.status = status;
                    }
                }
                ClientEvent::MediaReady { msg_id, path } => {
                    let pb = PathBuf::from(&path);
                    self.media_paths.insert(msg_id.clone(), pb.clone());
                    self.insert_media_texture(ctx, &msg_id, &pb);
                    self.status_text = "Media selesai diunduh".to_string();
                }
                ClientEvent::AvatarReady { jid, path } => {
                    let pb = PathBuf::from(&path);
                    self.insert_avatar_texture(ctx, &jid, &pb);
                }
                ClientEvent::SearchResults { results, .. } => {
                    self.global_search_results = results;
                }
                ClientEvent::Error(e) => {
                    self.error_banner = Some(e.to_string());
                }
            }
        }
    }

    fn preload_known_media(&mut self, ctx: &egui::Context) {
        let ids: Vec<String> = self
            .messages
            .iter()
            .filter(|m| m.has_media && !self.media_paths.contains_key(&m.id))
            .map(|m| m.id.clone())
            .collect();
        for id in ids {
            if let Ok(Some(meta)) = self.handle.store().get_media_meta(&id)
                && let Some(lp) = meta.local_path
            {
                let pb = PathBuf::from(lp);
                if pb.exists() {
                    self.media_paths.insert(id.clone(), pb.clone());
                    if meta.mime.as_deref().is_some_and(|m| m.starts_with("image/")) {
                        self.insert_media_texture(ctx, &id, &pb);
                    }
                }
            }
        }
    }

    fn insert_media_texture(&mut self, ctx: &egui::Context, msg_id: &str, path: &Path) {
        if self.media_textures.contains_key(msg_id) {
            return;
        }
        if let Some(tex) = load_image_texture(ctx, msg_id, path) {
            if self.media_lru.len() >= MAX_MEDIA_TEXTURES
                && let Some(oldest) = self.media_lru.pop_front()
            {
                self.media_textures.remove(&oldest);
            }
            self.media_lru.push_back(msg_id.to_string());
            self.media_textures.insert(msg_id.to_string(), tex);
        }
    }

    fn insert_avatar_texture(&mut self, ctx: &egui::Context, jid: &str, path: &Path) {
        if self.avatar_textures.contains_key(jid) {
            return;
        }
        if let Some(tex) = load_circular_avatar_texture(ctx, &format!("av_{jid}"), path, 88) {
            if self.avatar_lru.len() >= MAX_AVATAR_TEXTURES
                && let Some(oldest) = self.avatar_lru.pop_front()
            {
                self.avatar_textures.remove(&oldest);
            }
            self.avatar_lru.push_back(jid.to_string());
            self.avatar_textures.insert(jid.to_string(), tex);
        }
    }

    fn maybe_request_avatar(&mut self, jid: &str) {
        if matches!(self.conn_state, ConnectionState::Connected)
            && !self.avatar_requested.contains(jid)
            && !self.avatar_textures.contains_key(jid)
        {
            self.avatar_requested.insert(jid.to_string());
            self.send_cmd(ClientCommand::FetchAvatar {
                jid: jid.to_string(),
            });
        }
    }

    fn open_chat(&mut self, jid: String) {
        self.messages.clear();
        self.has_more_messages = false;
        self.reply_to_id = None;
        self.active_chat_jid = Some(jid.clone());
        self.maybe_request_avatar(&jid);
        self.send_cmd(ClientCommand::FetchMessages {
            chat_jid: jid.clone(),
            before_timestamp: None,
            limit: self.page_size,
        });
        self.send_cmd(ClientCommand::MarkRead { chat_jid: jid });
    }

    fn send_current_text(&mut self) {
        let text = self.composer.trim().to_string();
        if text.is_empty() {
            return;
        }
        if let Some(chat_jid) = self.active_chat_jid.clone() {
            let reply_to = self.reply_to_id.take();
            self.composer.clear();
            self.send_cmd(ClientCommand::SendText {
                chat_jid,
                text,
                reply_to,
            });
        }
    }
}

impl eframe::App for WaGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        egui::SidePanel::left("wa_icon_rail")
            .exact_width(58.0)
            .resizable(false)
            .frame(Frame::new().fill(BG_RAIL).inner_margin(Margin::symmetric(8, 14)))
            .show(ctx, |ui| {
                self.draw_icon_rail(ui);
            });

        egui::SidePanel::left("wa_chat_sidebar")
            .default_width(355.0)
            .min_width(260.0)
            .max_width(480.0)
            .frame(Frame::new().fill(BG_SIDEBAR))
            .show(ctx, |ui| {
                self.draw_sidebar(ui);
            });

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CHAT_CANVAS))
            .show(ctx, |ui| {
                if self.qr_payload.is_some() {
                    self.draw_qr_screen(ui);
                } else if self.active_chat_jid.is_some() {
                    self.draw_conversation(ui);
                } else {
                    self.draw_welcome(ui);
                }
            });

        self.draw_modals(ctx);
    }
}

impl WaGuiApp {
    fn draw_icon_rail(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            let unread_chats = self.chats.iter().filter(|c| c.unread_count > 0).count();
            let chat_btn = ui.add_sized(
                Vec2::new(40.0, 40.0),
                egui::Button::new(RichText::new("💬").size(18.0))
                    .fill(BG_ROW_SELECTED)
                    .corner_radius(CornerRadius::same(10)),
            );
            if chat_btn.on_hover_text("Daftar Obrolan").clicked() {
                self.filter = ChatFilter::All;
                self.send_cmd(ClientCommand::RefreshChats);
            }
            if unread_chats > 0 {
                Frame::new()
                    .fill(ACCENT_GREEN)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(5, 1))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("{unread_chats}"))
                                .size(10.5)
                                .strong()
                                .color(Color32::BLACK),
                        );
                    });
            }

            ui.add_space(10.0);
            if ui
                .add_sized(
                    Vec2::new(40.0, 40.0),
                    egui::Button::new(RichText::new("👥").size(17.0))
                        .fill(if self.filter == ChatFilter::Groups {
                            BG_ROW_SELECTED
                        } else {
                            Color32::TRANSPARENT
                        })
                        .corner_radius(CornerRadius::same(10)),
                )
                .on_hover_text("Filter Grup")
                .clicked()
            {
                self.filter = if self.filter == ChatFilter::Groups {
                    ChatFilter::All
                } else {
                    ChatFilter::Groups
                };
            }

            ui.add_space(8.0);
            if ui
                .add_sized(
                    Vec2::new(40.0, 40.0),
                    egui::Button::new(RichText::new("➕").size(17.0))
                        .fill(Color32::TRANSPARENT)
                        .corner_radius(CornerRadius::same(10)),
                )
                .on_hover_text("Obrolan baru")
                .clicked()
            {
                self.show_new_chat = true;
                self.new_chat_input.clear();
            }

            ui.add_space(6.0);
            if ui
                .add_sized(
                    Vec2::new(40.0, 40.0),
                    egui::Button::new(RichText::new("🔍").size(17.0))
                        .fill(Color32::TRANSPARENT)
                        .corner_radius(CornerRadius::same(10)),
                )
                .on_hover_text("Cari semua pesan (FTS5)")
                .clicked()
            {
                self.show_global_search = true;
            }

            ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                if ui
                    .add_sized(
                        Vec2::new(40.0, 36.0),
                        egui::Button::new(RichText::new("⎋").size(17.0))
                            .fill(Color32::TRANSPARENT)
                            .corner_radius(CornerRadius::same(10)),
                    )
                    .on_hover_text("Putuskan / Logout perangkat")
                    .clicked()
                {
                    self.confirm_logout = true;
                }

                ui.add_space(8.0);
                let dot_color = match self.conn_state {
                    ConnectionState::Connected => ACCENT_GREEN,
                    ConnectionState::WaitingForQr
                    | ConnectionState::Connecting
                    | ConnectionState::Handshaking
                    | ConnectionState::Reconnecting { .. } => Color32::from_rgb(245, 194, 17),
                    ConnectionState::Disconnected => Color32::from_rgb(224, 90, 90),
                };
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(14.0, 14.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 5.5, dot_color);
                resp.on_hover_text(&self.status_text);
            });
        });
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        Frame::new()
            .fill(BG_SIDEBAR)
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("WhatsApp")
                            .size(21.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let new_btn = egui::Button::new(
                            RichText::new(" + ").size(16.0).strong().color(Color32::BLACK),
                        )
                        .fill(ACCENT_GREEN)
                        .corner_radius(CornerRadius::same(8));
                        if ui.add(new_btn).on_hover_text("Chat baru").clicked() {
                            self.show_new_chat = true;
                            self.new_chat_input.clear();
                        }
                    });
                });

                ui.add_space(10.0);
                Frame::new()
                    .fill(BG_INPUT)
                    .corner_radius(CornerRadius::same(16))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("🔍").size(13.0).color(TEXT_MUTED));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.chat_search)
                                    .hint_text("Cari atau mulai obrolan baru")
                                    .frame(false)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    });

                ui.add_space(9.0);
                ui.horizontal(|ui| {
                    self.draw_filter_pill(ui, ChatFilter::All, "Semua");
                    let unread_n = self.chats.iter().filter(|c| c.unread_count > 0).count();
                    let unread_lbl = if unread_n > 0 {
                        format!("Belum dibaca {unread_n}")
                    } else {
                        "Belum dibaca".to_string()
                    };
                    self.draw_filter_pill(ui, ChatFilter::Unread, &unread_lbl);
                    self.draw_filter_pill(ui, ChatFilter::Groups, "Grup");
                });
            });

        ui.painter().hline(
            ui.available_rect_before_wrap().x_range(),
            ui.cursor().top(),
            Stroke::new(1.0_f32, BG_DIVIDER),
        );

        let query_lower = self.chat_search.to_lowercase();
        let filtered: Vec<ChatSummary> = self
            .chats
            .iter()
            .filter(|c| match self.filter {
                ChatFilter::All => true,
                ChatFilter::Unread => c.unread_count > 0,
                ChatFilter::Groups => c.jid.ends_with("@g.us"),
            })
            .filter(|c| {
                query_lower.is_empty()
                    || c.title.to_lowercase().contains(&query_lower)
                    || c.jid.to_lowercase().contains(&query_lower)
            })
            .cloned()
            .collect();

        let mut avatars_to_fetch = Vec::new();
        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (idx, chat) in filtered.into_iter().enumerate() {
                if idx < 24 && !self.avatar_requested.contains(&chat.jid) {
                    avatars_to_fetch.push(chat.jid.clone());
                }
                let selected = self.active_chat_jid.as_deref() == Some(&chat.jid);
                let row_bg = if selected {
                    BG_ROW_SELECTED
                } else {
                    Color32::TRANSPARENT
                };
                let resp = Frame::new()
                    .fill(row_bg)
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            draw_avatar(
                                ui,
                                &chat.jid,
                                self.avatar_textures.get(&chat.jid),
                                46.0,
                            );
                            ui.add_space(11.0);
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(truncate_str(&chat.title, 25))
                                            .size(15.0)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let ts_col = if chat.unread_count > 0 {
                                            ACCENT_GREEN
                                        } else {
                                            TEXT_MUTED
                                        };
                                        if chat.last_msg_ts > 0 {
                                            ui.label(
                                                RichText::new(format_chat_list_ts(chat.last_msg_ts))
                                                    .size(11.5)
                                                    .color(ts_col),
                                            );
                                        }
                                    });
                                });
                                ui.add_space(2.0);
                                ui.horizontal(|ui| {
                                    let preview = chat
                                        .last_msg_preview
                                        .as_deref()
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or(if chat.jid.ends_with("@g.us") {
                                            "Grup WhatsApp"
                                        } else {
                                            "Ketuk untuk membuka chat"
                                        });
                                    ui.label(
                                        RichText::new(truncate_str(preview, 32))
                                            .size(13.0)
                                            .color(TEXT_MUTED),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if chat.unread_count > 0 {
                                            Frame::new()
                                                .fill(ACCENT_GREEN)
                                                .corner_radius(CornerRadius::same(10))
                                                .inner_margin(Margin::symmetric(6, 1))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new(chat.unread_count.to_string())
                                                            .size(11.0)
                                                            .strong()
                                                            .color(Color32::BLACK),
                                                    );
                                                });
                                        }
                                        if chat.pinned {
                                            ui.label(RichText::new("📌").size(11.0).color(TEXT_MUTED));
                                        }
                                        if chat.muted_until > chrono::Utc::now().timestamp() {
                                            ui.label(RichText::new("🔇").size(11.0).color(TEXT_MUTED));
                                        }
                                    });
                                });
                            });
                        });
                    })
                    .response
                    .interact(Sense::click());

                if resp.clicked() {
                    self.open_chat(chat.jid);
                }
                let r = ui.available_rect_before_wrap();
                ui.painter().hline(
                    (r.left() + 68.0)..=r.right(),
                    ui.cursor().top(),
                    Stroke::new(0.75_f32, BG_DIVIDER),
                );
            }
        });

        for jid in avatars_to_fetch {
            self.maybe_request_avatar(&jid);
        }
    }

    fn draw_filter_pill(&mut self, ui: &mut egui::Ui, f: ChatFilter, label: &str) {
        let active = self.filter == f;
        let fill = if active {
            Color32::from_rgb(10, 54, 44)
        } else {
            BG_INPUT
        };
        let text_col = if active { ACCENT_GREEN } else { TEXT_MUTED };
        let btn = egui::Button::new(RichText::new(label).size(12.5).color(text_col))
            .fill(fill)
            .corner_radius(CornerRadius::same(14));
        if ui.add(btn).clicked() {
            self.filter = f;
        }
    }

    fn draw_qr_screen(&mut self, ui: &mut egui::Ui) {
        ui.centered_and_justified(|ui| {
            Frame::new()
                .fill(BG_HEADER)
                .corner_radius(CornerRadius::same(16))
                .inner_margin(Margin::same(28))
                .show(ui, |ui| {
                    ui.set_max_width(420.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("Tautkan Perangkat WhatsApp")
                                .size(22.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "Buka WhatsApp di ponsel → Perangkat Tertaut → Tautkan perangkat, lalu pindai kode QR ini.",
                            )
                            .size(13.5)
                            .color(TEXT_MUTED),
                        );
                        ui.add_space(18.0);
                        if let Some(tex) = &self.qr_texture {
                            Frame::new()
                                .fill(Color32::WHITE)
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    ui.image((tex.id(), Vec2::splat(256.0)));
                                });
                        }
                        ui.add_space(14.0);
                        ui.label(RichText::new(&self.status_text).size(12.5).color(ACCENT_GREEN));
                        if let Some(err) = &self.error_banner {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(err)
                                    .size(12.0)
                                    .color(Color32::from_rgb(255, 160, 160)),
                            );
                        }
                        if matches!(self.conn_state, ConnectionState::Disconnected) {
                            ui.add_space(12.0);
                            let retry_btn = egui::Button::new(
                                RichText::new("Muat Ulang QR")
                                    .size(13.5)
                                    .strong()
                                    .color(Color32::BLACK),
                            )
                            .fill(ACCENT_GREEN)
                            .corner_radius(CornerRadius::same(8));
                            if ui.add(retry_btn).clicked() {
                                self.error_banner = None;
                                self.status_text = "Menghubungkan ulang...".to_string();
                                self.send_cmd(ClientCommand::StartPairing);
                            }
                        }
                    });
                });
        });
    }

    fn draw_welcome(&self, ui: &mut egui::Ui) {
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("WhatsApp Pure Rust")
                        .size(26.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Pilih obrolan di sebelah kiri atau klik + untuk memulai chat baru.")
                        .size(14.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                ui.label(RichText::new(&self.status_text).size(12.5).color(ACCENT_GREEN));
            });
        });
    }

    fn draw_conversation(&mut self, ui: &mut egui::Ui) {
        let Some(active_jid) = self.active_chat_jid.clone() else {
            return;
        };
        let chat_title = self
            .chats
            .iter()
            .find(|c| c.jid == active_jid)
            .map(|c| c.title.clone())
            .unwrap_or_else(|| active_jid.clone());
        let is_group = active_jid.ends_with("@g.us");

        // Top conversation header
        Frame::new()
            .fill(BG_HEADER)
            .inner_margin(Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_avatar(
                        ui,
                        &active_jid,
                        self.avatar_textures.get(&active_jid),
                        40.0,
                    );
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(&chat_title)
                                .size(15.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        let sub = if is_group {
                            format!("Grup · {}", self.status_text)
                        } else {
                            format!("{active_jid} · {}", self.status_text)
                        };
                        ui.label(RichText::new(sub).size(12.0).color(TEXT_MUTED));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("🔍").size(15.0))
                                    .fill(Color32::TRANSPARENT),
                            )
                            .on_hover_text("Cari pesan")
                            .clicked()
                        {
                            self.show_global_search = true;
                        }
                        if self.has_more_messages
                            && ui
                                .button(RichText::new("Muat lama").size(12.0))
                                .clicked()
                            && let Some(oldest) = self.messages.first()
                        {
                            self.send_cmd(ClientCommand::FetchMessages {
                                chat_jid: active_jid.clone(),
                                before_timestamp: Some(oldest.to_cursor()),
                                limit: self.page_size,
                            });
                        }
                    });
                });
            });

        if let Some(err) = self.error_banner.clone() {
            Frame::new()
                .fill(Color32::from_rgb(70, 32, 34))
                .inner_margin(Margin::symmetric(14, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Info sinkronisasi: {err}"))
                                .size(12.0)
                                .color(Color32::from_rgb(255, 190, 190)),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Tutup").clicked() {
                                self.error_banner = None;
                            }
                        });
                    });
                });
        }

        // Bottom composer bar
        egui::TopBottomPanel::bottom("wa_composer_bar")
            .frame(Frame::new().fill(BG_HEADER).inner_margin(Margin::symmetric(14, 10)))
            .show_inside(ui, |ui| {
                if let Some(rep_id) = self.reply_to_id.clone() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Membalas pesan: {rep_id}"))
                                .size(12.0)
                                .color(ACCENT_GREEN),
                        );
                        if ui.small_button("✕").clicked() {
                            self.reply_to_id = None;
                        }
                    });
                    ui.add_space(4.0);
                }

                ui.horizontal(|ui| {
                    let attach_btn = egui::Button::new(RichText::new("📎").size(17.0))
                        .fill(Color32::TRANSPARENT);
                    if ui
                        .add(attach_btn)
                        .on_hover_text("Kirim gambar atau dokumen")
                        .clicked()
                        && let Some(path) = rfd::FileDialog::new().pick_file()
                    {
                        self.status_text = format!("Mengunggah {}...", path.display());
                        self.send_cmd(ClientCommand::SendMedia {
                            chat_jid: active_jid.clone(),
                            file_path: path.to_string_lossy().to_string(),
                            caption: None,
                        });
                    }

                    let mut send_pressed = false;
                    Frame::new()
                        .fill(BG_INPUT)
                        .corner_radius(CornerRadius::same(18))
                        .inner_margin(Margin::symmetric(14, 8))
                        .show(ui, |ui| {
                            let avail = (ui.available_width() - 52.0).max(120.0);
                            let resp = ui.add_sized(
                                Vec2::new(avail, 22.0),
                                egui::TextEdit::singleline(&mut self.composer)
                                    .hint_text("Ketik pesan")
                                    .frame(false),
                            );
                            if resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                send_pressed = true;
                                resp.request_focus();
                            }
                        });

                    let send_btn = egui::Button::new(
                        RichText::new("➤").size(16.0).color(Color32::BLACK),
                    )
                    .fill(ACCENT_GREEN)
                    .corner_radius(CornerRadius::same(18));
                    if ui.add_sized(Vec2::new(38.0, 36.0), send_btn).clicked() || send_pressed {
                        self.send_current_text();
                    }
                });
            });

        // Scrollable message bubbles
        let msgs = self.messages.clone();
        let mut download_req: Option<String> = None;
        let mut reply_req: Option<String> = None;

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.add_space(10.0);
                if msgs.is_empty() {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        Frame::new()
                            .fill(BG_DATE_PILL)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(14, 8))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("Belum ada pesan tersimpan di obrolan ini. Pesan baru atau sinkronisasi dari ponsel akan muncul di sini.")
                                        .size(12.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                    });
                }

                let max_bubble_w = (ui.available_width() * 0.68).clamp(220.0, 620.0);
                let mut prev_day = String::new();

                for msg in &msgs {
                    let day_label = format_date_pill(msg.timestamp);
                    if day_label != prev_day {
                        prev_day = day_label.clone();
                        ui.add_space(6.0);
                        ui.vertical_centered(|ui| {
                            Frame::new()
                                .fill(BG_DATE_PILL)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&day_label)
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                        });
                        ui.add_space(4.0);
                    }

                    let align = if msg.from_me {
                        Align::Max
                    } else {
                        Align::Min
                    };
                    ui.with_layout(Layout::top_down(align), |ui| {
                        let fill = if msg.from_me {
                            BG_BUBBLE_OUT
                        } else {
                            BG_BUBBLE_IN
                        };
                        let bubble = Frame::new()
                            .fill(fill)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 8))
                            .outer_margin(Margin::symmetric(20, 2));
                        let resp = bubble
                            .show(ui, |ui| {
                                ui.set_max_width(max_bubble_w);
                                if is_group && !msg.from_me {
                                    let sender_disp = self
                                        .contacts
                                        .get(&msg.sender_jid)
                                        .map(String::as_str)
                                        .unwrap_or(&msg.sender_jid);
                                    ui.label(
                                        RichText::new(sender_disp)
                                            .size(12.0)
                                            .strong()
                                            .color(avatar_color(&msg.sender_jid)),
                                    );
                                }
                                if let Some(rep) = &msg.reply_to_id {
                                    Frame::new()
                                        .fill(Color32::from_black_alpha(65))
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(8, 4))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!("Membalas {rep}"))
                                                    .size(11.5)
                                                    .color(ACCENT_GREEN),
                                            );
                                        });
                                    ui.add_space(4.0);
                                }

                                if let Some(tex) = self.media_textures.get(&msg.id) {
                                    let sz = tex.size_vec2();
                                    let scale = (320.0 / sz.x).min(1.0);
                                    ui.image((tex.id(), sz * scale));
                                    ui.add_space(4.0);
                                } else if msg.has_media {
                                    if let Some(path) = self.media_paths.get(&msg.id) {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(
                                                    path.file_name()
                                                        .and_then(|n| n.to_str())
                                                        .unwrap_or("file"),
                                                )
                                                .size(12.5)
                                                .color(TEXT_PRIMARY),
                                            );
                                            if ui.small_button("Buka").clicked() {
                                                let _ = std::process::Command::new("xdg-open")
                                                    .arg(path)
                                                    .spawn();
                                            }
                                        });
                                    } else if ui.small_button("⬇ Unduh Media").clicked() {
                                        download_req = Some(msg.id.clone());
                                    }
                                }

                                ui.label(RichText::new(&msg.body).size(14.0).color(TEXT_PRIMARY));

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if msg.from_me {
                                        let (tick_str, tick_col) = match msg.status {
                                            MessageStatus::Pending => ("◷", TEXT_MUTED),
                                            MessageStatus::ServerAck => ("✓", TEXT_MUTED),
                                            MessageStatus::Delivered => ("✓✓", TEXT_MUTED),
                                            MessageStatus::Read => ("✓✓", TICK_READ),
                                            MessageStatus::Error => ("!", Color32::RED),
                                        };
                                        ui.label(RichText::new(tick_str).size(11.0).color(tick_col));
                                    }
                                    ui.label(
                                        RichText::new(format_ts(msg.timestamp))
                                            .size(10.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                            })
                            .response
                            .interact(Sense::click());

                        if resp.secondary_clicked() || resp.double_clicked() {
                            reply_req = Some(msg.id.clone());
                        }
                        resp.on_hover_text("Klik 2x / klik kanan untuk membalas");
                    });
                }

                if self.scroll_to_bottom {
                    ui.scroll_to_cursor(Some(Align::BOTTOM));
                    self.scroll_to_bottom = false;
                }
                ui.add_space(10.0);
            });

        if let Some(id) = download_req {
            self.send_cmd(ClientCommand::DownloadMedia { msg_id: id });
        }
        if let Some(id) = reply_req {
            self.reply_to_id = Some(id);
        }
    }

    fn draw_modals(&mut self, ctx: &egui::Context) {
        if self.show_new_chat {
            egui::Window::new("Mulai Obrolan Baru")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("Masukkan nomor HP (contoh: 628123456789) atau JID:");
                    let resp = ui.text_edit_singleline(&mut self.new_chat_input);
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.horizontal(|ui| {
                        if ui.button("Buka Chat").clicked() || enter {
                            let raw = self.new_chat_input.trim().to_string();
                            if !raw.is_empty() {
                                let jid = normalize_jid_input(&raw);
                                self.send_cmd(ClientCommand::StartChat {
                                    jid: jid.clone(),
                                    title: None,
                                });
                                self.open_chat(jid);
                                self.show_new_chat = false;
                            }
                        }
                        if ui.button("Batal").clicked() {
                            self.show_new_chat = false;
                        }
                    });
                });
        }

        if self.show_global_search {
            egui::Window::new("Cari Pesan Lokal (FTS5)")
                .collapsible(false)
                .default_size(Vec2::new(460.0, 360.0))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let resp = ui.text_edit_singleline(&mut self.global_search_query);
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button("Cari").clicked() || enter {
                            let q = self.global_search_query.trim().to_string();
                            if !q.is_empty() {
                                self.send_cmd(ClientCommand::SearchMessages {
                                    query: q,
                                    limit: 30,
                                });
                            }
                        }
                        if ui.button("Tutup").clicked() {
                            self.show_global_search = false;
                        }
                    });
                    ui.separator();
                    let results = self.global_search_results.clone();
                    ScrollArea::vertical().show(ui, |ui| {
                        for hit in results {
                            if ui
                                .selectable_label(
                                    false,
                                    format!(
                                        "[{}] {}: {}",
                                        format_ts(hit.timestamp),
                                        hit.chat_jid,
                                        hit.body
                                    ),
                                )
                                .clicked()
                            {
                                self.open_chat(hit.chat_jid);
                                self.show_global_search = false;
                            }
                        }
                    });
                });
        }

        if self.confirm_logout {
            egui::Window::new("Putuskan Tautan Perangkat?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("Kunci sesi dan pairing lokal akan dihapus.");
                    ui.horizontal(|ui| {
                        if ui.button("Ya, Logout & Reset").clicked() {
                            let _ = self.handle.store().clear_device_identity();
                            self.chats.clear();
                            self.messages.clear();
                            self.avatar_textures.clear();
                            self.avatar_requested.clear();
                            self.active_chat_jid = None;
                            self.confirm_logout = false;
                            self.send_cmd(ClientCommand::Disconnect);
                            self.send_cmd(ClientCommand::StartPairing);
                        }
                        if ui.button("Batal").clicked() {
                            self.confirm_logout = false;
                        }
                    });
                });
        }
    }
}

fn apply_wa_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_SIDEBAR;
    visuals.window_fill = BG_HEADER;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    ctx.set_visuals(visuals);
}

fn draw_avatar(ui: &mut egui::Ui, jid: &str, texture: Option<&TextureHandle>, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if let Some(tex) = texture {
        ui.painter().image(
            tex.id(),
            rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
        return;
    }

    let c = rect.center();
    let r = size * 0.5;
    let is_group = jid.ends_with("@g.us");
    ui.painter().circle_filled(c, r, AVATAR_DEFAULT_BG);
    let icon_col = Color32::from_rgb(209, 215, 219);

    if is_group {
        // Two-person group silhouette
        ui.painter()
            .circle_filled(Pos2::new(c.x - r * 0.22, c.y - r * 0.14), r * 0.2, icon_col);
        ui.painter()
            .circle_filled(Pos2::new(c.x + r * 0.22, c.y - r * 0.18), r * 0.17, icon_col);
        ui.painter().rect_filled(
            Rect::from_center_size(
                Pos2::new(c.x - r * 0.22, c.y + r * 0.28),
                Vec2::new(r * 0.62, r * 0.34),
            ),
            CornerRadius::same((r * 0.18) as u8),
            icon_col,
        );
        ui.painter().rect_filled(
            Rect::from_center_size(
                Pos2::new(c.x + r * 0.24, c.y + r * 0.24),
                Vec2::new(r * 0.5, r * 0.3),
            ),
            CornerRadius::same((r * 0.15) as u8),
            icon_col,
        );
    } else {
        // Single-person silhouette
        ui.painter()
            .circle_filled(Pos2::new(c.x, c.y - r * 0.18), r * 0.25, icon_col);
        ui.painter().rect_filled(
            Rect::from_center_size(
                Pos2::new(c.x, c.y + r * 0.32),
                Vec2::new(r * 0.85, r * 0.4),
            ),
            CornerRadius::same((r * 0.22) as u8),
            icon_col,
        );
    }
}

fn avatar_color(seed: &str) -> Color32 {
    const PALETTE: &[Color32] = &[
        Color32::from_rgb(0, 168, 132),
        Color32::from_rgb(83, 189, 235),
        Color32::from_rgb(179, 136, 255),
        Color32::from_rgb(245, 166, 35),
        Color32::from_rgb(255, 122, 162),
        Color32::from_rgb(130, 210, 140),
    ];
    let sum: usize = seed.bytes().map(usize::from).sum();
    PALETTE[sum % PALETTE.len()]
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

fn format_ts(ts: i64) -> String {
    match Local.timestamp_opt(ts, 0) {
        chrono::LocalResult::Single(dt) => dt.format("%H:%M").to_string(),
        _ => DateTime::from_timestamp(ts, 0)
            .map(|d| d.format("%H:%M").to_string())
            .unwrap_or_else(|| "--:--".to_string()),
    }
}

fn format_chat_list_ts(ts: i64) -> String {
    let now = Local::now().date_naive();
    if let chrono::LocalResult::Single(dt) = Local.timestamp_opt(ts, 0) {
        if dt.date_naive() == now {
            return dt.format("%H:%M").to_string();
        }
        return dt.format("%d/%m/%Y").to_string();
    }
    format_ts(ts)
}

fn format_date_pill(ts: i64) -> String {
    let today = Local::now().date_naive();
    if let chrono::LocalResult::Single(dt) = Local.timestamp_opt(ts, 0) {
        let d = dt.date_naive();
        if d == today {
            return "Hari ini".to_string();
        }
        if Some(d) == today.pred_opt() {
            return "Kemarin".to_string();
        }
        return dt.format("%d/%m/%Y").to_string();
    }
    "--".to_string()
}

fn normalize_jid_input(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('@') {
        trimmed.to_string()
    } else {
        let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("{digits}@s.whatsapp.net")
    }
}

fn send_desktop_notification(sender: &str, body: &str) {
    let summary = format!("WhatsApp · {sender}");
    let preview: String = body.chars().take(120).collect();
    let _ = notify_rust::Notification::new()
        .summary(&summary)
        .body(&preview)
        .appname("wa-rust")
        .timeout(notify_rust::Timeout::Milliseconds(4000))
        .show();
}
