use crate::notify::send_desktop_notification;
use crate::qr::render_qr_unicode_with_invert;
use anyhow::Result;
use chrono::{DateTime, Local, TimeZone};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use std::io;
use std::time::Duration;
use tokio::sync::broadcast;
use wa_client::{ClientCommand, ClientEvent, ConnectionState, UiMessage, WaClientHandle};
use wa_store::{ChatSummary, MessageStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    ChatList,
    Messages,
    Input,
}

pub struct TuiApp {
    handle: WaClientHandle,
    notifications_enabled: bool,
    page_size: usize,
    conn_state: ConnectionState,
    chats: Vec<ChatSummary>,
    chat_state: ListState,
    active_chat_jid: Option<String>,
    /// Bounded buffer holding only the currently open chat's paginated messages.
    messages: Vec<UiMessage>,
    msg_state: ListState,
    has_more_messages: bool,
    focus: FocusPane,
    input: String,
    reply_to_id: Option<String>,
    qr_payload: Option<String>,
    qr_invert: bool,
    search_mode: bool,
    search_query: String,
    search_results: Vec<UiMessage>,
    new_chat_mode: bool,
    new_chat_input: String,
    attach_mode: bool,
    attach_input: String,
    status_banner: String,
    should_quit: bool,
}

impl TuiApp {
    pub fn new(handle: WaClientHandle, notifications_enabled: bool, page_size: usize) -> Self {
        Self {
            handle,
            notifications_enabled,
            page_size,
            conn_state: ConnectionState::Disconnected,
            chats: Vec::new(),
            chat_state: ListState::default(),
            active_chat_jid: None,
            messages: Vec::new(),
            msg_state: ListState::default(),
            has_more_messages: false,
            focus: FocusPane::ChatList,
            input: String::new(),
            reply_to_id: None,
            qr_payload: None,
            qr_invert: false,
            search_mode: false,
            search_query: String::new(),
            search_results: Vec::new(),
            new_chat_mode: false,
            new_chat_input: String::new(),
            attach_mode: false,
            attach_input: String::new(),
            status_banner: "Tab: panel | n: chat baru | a: kirim file | r: balas | d: unduh | /: cari | q: keluar".to_string(),
            should_quit: false,
        }
    }

    pub async fn run(&mut self) -> Result<()> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let mut rx = self.handle.subscribe();
        self.handle.send_command(ClientCommand::RefreshChats).await?;
        self.handle.send_command(ClientCommand::Connect).await?;

        let tick_rate = Duration::from_millis(60);
        let res = self.event_loop(&mut terminal, &mut rx, tick_rate).await;

        disable_raw_mode()?;
        execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
        terminal.show_cursor()?;

        let _ = self.handle.send_command(ClientCommand::Shutdown).await;
        res
    }

    async fn event_loop(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
        rx: &mut broadcast::Receiver<ClientEvent>,
        tick_rate: Duration,
    ) -> Result<()> {
        while !self.should_quit {
            terminal.draw(|f| self.draw(f))?;

            while let Ok(ev) = rx.try_recv() {
                self.handle_client_event(ev);
            }

            if event::poll(tick_rate)?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                self.handle_key(key.code, key.modifiers).await;
            }
        }
        Ok(())
    }

    fn handle_client_event(&mut self, ev: ClientEvent) {
        match ev {
            ClientEvent::ConnectionStateChanged(st) => {
                if matches!(st, ConnectionState::Connected) {
                    self.qr_payload = None;
                }
                self.conn_state = st;
            }
            ClientEvent::QrCodeUpdated(qr) => {
                self.qr_payload = Some(qr);
                self.status_banner = "Pindai QR code dari WhatsApp -> Perangkat Tertaut".to_string();
            }
            ClientEvent::Paired { jid, .. } => {
                self.qr_payload = None;
                self.status_banner = format!("Terhubung sebagai {jid}");
            }
            ClientEvent::ChatListUpdated(chats) => {
                let prev_selected = self
                    .chat_state
                    .selected()
                    .and_then(|i| self.chats.get(i).map(|c| c.jid.clone()));
                self.chats = chats;
                if let Some(jid) = prev_selected {
                    if let Some(pos) = self.chats.iter().position(|c| c.jid == jid) {
                        self.chat_state.select(Some(pos));
                    }
                } else if !self.chats.is_empty() && self.chat_state.selected().is_none() {
                    self.chat_state.select(Some(0));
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
                        let added = messages.len();
                        let mut combined = messages;
                        combined.append(&mut self.messages);
                        self.messages = combined;
                        if added > 0 {
                            self.msg_state.select(Some(0));
                        }
                    } else {
                        self.messages = messages;
                        if !self.messages.is_empty() {
                            self.msg_state.select(Some(self.messages.len() - 1));
                        } else {
                            self.msg_state.select(None);
                        }
                    }
                }
            }
            ClientEvent::MessageReceived(msg) => {
                if !msg.from_me && self.notifications_enabled {
                    let now = chrono::Utc::now().timestamp();
                    let muted = self
                        .chats
                        .iter()
                        .find(|c| c.jid == msg.chat_jid)
                        .is_some_and(|c| c.muted_until > now);
                    if !muted {
                        send_desktop_notification(&msg.sender_jid, &msg.body);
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
                    self.msg_state.select(Some(self.messages.len() - 1));
                }
            }
            ClientEvent::MessageAckUpdated { msg_id, status } => {
                if let Some(m) = self.messages.iter_mut().find(|m| m.id == msg_id) {
                    m.status = status;
                }
            }
            ClientEvent::MediaReady { msg_id, path } => {
                self.status_banner = format!("Media {msg_id} tersimpan di {path}");
            }
            ClientEvent::AvatarReady { .. } => {}
            ClientEvent::SearchResults { results, .. } => {
                self.search_results = results;
            }
            ClientEvent::Error(e) => {
                self.status_banner = format!("Error: {e}");
            }
        }
    }

    async fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.qr_payload.is_some() && code == KeyCode::Char('i') {
            self.qr_invert = !self.qr_invert;
            return;
        }

        if self.new_chat_mode {
            match code {
                KeyCode::Esc => {
                    self.new_chat_mode = false;
                    self.new_chat_input.clear();
                }
                KeyCode::Enter => {
                    let raw = self.new_chat_input.trim().to_string();
                    self.new_chat_mode = false;
                    self.new_chat_input.clear();
                    if !raw.is_empty() {
                        let jid = normalize_jid_input(&raw);
                        self.messages.clear();
                        self.msg_state.select(None);
                        self.has_more_messages = false;
                        self.active_chat_jid = Some(jid.clone());
                        self.focus = FocusPane::Input;
                        let _ = self
                            .handle
                            .send_command(ClientCommand::StartChat {
                                jid: jid.clone(),
                                title: None,
                            })
                            .await;
                        let _ = self
                            .handle
                            .send_command(ClientCommand::FetchMessages {
                                chat_jid: jid,
                                before_timestamp: None,
                                limit: self.page_size,
                            })
                            .await;
                    }
                }
                KeyCode::Backspace => {
                    self.new_chat_input.pop();
                }
                KeyCode::Char(c) => {
                    self.new_chat_input.push(c);
                }
                _ => {}
            }
            return;
        }

        if self.attach_mode {
            match code {
                KeyCode::Esc => {
                    self.attach_mode = false;
                    self.attach_input.clear();
                }
                KeyCode::Enter => {
                    let raw = self.attach_input.trim().to_string();
                    self.attach_mode = false;
                    self.attach_input.clear();
                    if !raw.is_empty()
                        && let Some(chat_jid) = self.active_chat_jid.clone()
                    {
                        let (path_str, caption) = match raw.split_once('|') {
                            Some((p, c)) => (p.trim().to_string(), Some(c.trim().to_string())),
                            None => (raw, None),
                        };
                        self.status_banner = format!("Mengunggah {path_str}...");
                        let _ = self
                            .handle
                            .send_command(ClientCommand::SendMedia {
                                chat_jid,
                                file_path: path_str,
                                caption,
                            })
                            .await;
                    }
                }
                KeyCode::Backspace => {
                    self.attach_input.pop();
                }
                KeyCode::Char(c) => {
                    self.attach_input.push(c);
                }
                _ => {}
            }
            return;
        }

        if self.search_mode {
            match code {
                KeyCode::Esc => {
                    self.search_mode = false;
                    self.search_query.clear();
                    self.search_results.clear();
                }
                KeyCode::Enter => {
                    if !self.search_query.trim().is_empty() {
                        let _ = self
                            .handle
                            .send_command(ClientCommand::SearchMessages {
                                query: self.search_query.trim().to_string(),
                                limit: 25,
                            })
                            .await;
                    }
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                }
                KeyCode::Char(c) => {
                    self.search_query.push(c);
                }
                _ => {}
            }
            return;
        }

        if self.focus == FocusPane::Input {
            match code {
                KeyCode::Esc | KeyCode::Tab => {
                    self.focus = FocusPane::ChatList;
                }
                KeyCode::Enter => {
                    let text = self.input.trim().to_string();
                    if !text.is_empty()
                        && let Some(chat_jid) = self.active_chat_jid.clone()
                    {
                        let reply_to = self.reply_to_id.take();
                        self.input.clear();
                        let _ = self
                            .handle
                            .send_command(ClientCommand::SendText {
                                chat_jid,
                                text,
                                reply_to,
                            })
                            .await;
                    }
                }
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) => {
                    self.input.push(c);
                }
                _ => {}
            }
            return;
        }

        match code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Tab => {
                self.focus = match self.focus {
                    FocusPane::ChatList => FocusPane::Messages,
                    FocusPane::Messages => FocusPane::Input,
                    FocusPane::Input => FocusPane::ChatList,
                };
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
                self.search_query.clear();
                self.search_results.clear();
            }
            KeyCode::Char('n') => {
                self.new_chat_mode = true;
                self.new_chat_input.clear();
            }
            KeyCode::Char('a') => {
                if self.active_chat_jid.is_some() {
                    self.attach_mode = true;
                    self.attach_input.clear();
                } else {
                    self.status_banner = "Pilih atau buka chat dulu sebelum mengirim file.".to_string();
                }
            }
            KeyCode::Char('j') | KeyCode::Down => match self.focus {
                FocusPane::ChatList => {
                    if !self.chats.is_empty() {
                        let next = self
                            .chat_state
                            .selected()
                            .map_or(0, |i| (i + 1).min(self.chats.len() - 1));
                        self.chat_state.select(Some(next));
                    }
                }
                FocusPane::Messages => {
                    if !self.messages.is_empty() {
                        let next = self
                            .msg_state
                            .selected()
                            .map_or(0, |i| (i + 1).min(self.messages.len() - 1));
                        self.msg_state.select(Some(next));
                    }
                }
                FocusPane::Input => {}
            },
            KeyCode::Char('k') | KeyCode::Up => match self.focus {
                FocusPane::ChatList => {
                    if !self.chats.is_empty() {
                        let prev = self.chat_state.selected().map_or(0, |i| i.saturating_sub(1));
                        self.chat_state.select(Some(prev));
                    }
                }
                FocusPane::Messages => {
                    if !self.messages.is_empty() {
                        let prev = self.msg_state.selected().map_or(0, |i| i.saturating_sub(1));
                        self.msg_state.select(Some(prev));
                        if prev == 0 && self.has_more_messages {
                            self.load_older_messages().await;
                        }
                    }
                }
                FocusPane::Input => {}
            },
            KeyCode::Char('g') | KeyCode::PageUp if self.focus == FocusPane::Messages => {
                if self.has_more_messages {
                    self.load_older_messages().await;
                }
            }
            KeyCode::Char('r') if self.focus == FocusPane::Messages => {
                if let Some(sel) = self.msg_state.selected().and_then(|i| self.messages.get(i)) {
                    self.reply_to_id = Some(sel.id.clone());
                    self.focus = FocusPane::Input;
                }
            }
            KeyCode::Char('d') if self.focus == FocusPane::Messages => {
                if let Some(sel) = self.msg_state.selected().and_then(|i| self.messages.get(i))
                    && sel.has_media
                {
                    let _ = self
                        .handle
                        .send_command(ClientCommand::DownloadMedia {
                            msg_id: sel.id.clone(),
                        })
                        .await;
                }
            }
            KeyCode::Enter if self.focus == FocusPane::ChatList => {
                if let Some(chat) = self
                    .chat_state
                    .selected()
                    .and_then(|i| self.chats.get(i))
                    .cloned()
                {
                    // Release previous chat message buffer immediately per PRD FR-17
                    self.messages.clear();
                    self.msg_state.select(None);
                    self.has_more_messages = false;
                    self.active_chat_jid = Some(chat.jid.clone());
                    self.focus = FocusPane::Input;
                    let _ = self
                        .handle
                        .send_command(ClientCommand::FetchMessages {
                            chat_jid: chat.jid.clone(),
                            before_timestamp: None,
                            limit: self.page_size,
                        })
                        .await;
                    let _ = self
                        .handle
                        .send_command(ClientCommand::MarkRead { chat_jid: chat.jid })
                        .await;
                }
            }
            _ => {}
        }
    }

    async fn load_older_messages(&self) {
        if let (Some(chat_jid), Some(oldest)) = (&self.active_chat_jid, self.messages.first()) {
            let _ = self
                .handle
                .send_command(ClientCommand::FetchMessages {
                    chat_jid: chat_jid.clone(),
                    before_timestamp: Some(oldest.to_cursor()),
                    limit: self.page_size,
                })
                .await;
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let root = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(8),
                Constraint::Length(1),
            ])
            .split(f.area());

        // Top status bar
        let status_label = match &self.conn_state {
            ConnectionState::Connected => "TERHUBUNG (Noise+Signal)".to_string(),
            ConnectionState::WaitingForQr => "MENUNGGU SCAN QR".to_string(),
            ConnectionState::Handshaking => "HANDSHAKE NOISE XX".to_string(),
            ConnectionState::Connecting => "MENGHUBUNGKAN...".to_string(),
            ConnectionState::Reconnecting { attempt, delay_ms } => {
                format!("RECONNECT #{attempt} ({delay_ms}ms)")
            }
            ConnectionState::Disconnected => "TERPUTUS".to_string(),
        };
        let header = Paragraph::new(Line::from(vec![
            Span::styled(
                " wa-rust ",
                Style::default()
                    .bg(Color::Green)
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("  [{status_label}]  ")),
            Span::styled(
                format!("Pesan dimuat: {}", self.messages.len()),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
        f.render_widget(header, root[0]);

        // Main 2-panel split
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(32), Constraint::Percentage(68)])
            .split(root[1]);

        self.draw_chat_list(f, cols[0]);
        self.draw_conversation(f, cols[1]);

        // Bottom help/status bar
        let footer = Paragraph::new(self.status_banner.as_str())
            .style(Style::default().fg(Color::DarkGray));
        f.render_widget(footer, root[2]);

        if let Some(qr) = &self.qr_payload {
            self.draw_qr_modal(f, qr);
        } else if self.new_chat_mode {
            self.draw_prompt_modal(
                f,
                " Chat Baru (Nomor HP e.g. 628123... atau JID) — Enter buka, Esc batal ",
                &self.new_chat_input,
            );
        } else if self.attach_mode {
            self.draw_prompt_modal(
                f,
                " Kirim Media (path/file.jpg atau path|caption) — Enter kirim, Esc batal ",
                &self.attach_input,
            );
        } else if self.search_mode {
            self.draw_search_modal(f);
        }
    }

    fn draw_prompt_modal(&self, f: &mut Frame, title: &str, value: &str) {
        let area = centered_rect(65, 22, f.area());
        f.render_widget(Clear, area);
        let box_widget = Paragraph::new(value).block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        f.render_widget(box_widget, area);
    }

    fn draw_chat_list(&mut self, f: &mut Frame, area: Rect) {
        let items: Vec<ListItem> = self
            .chats
            .iter()
            .map(|c| {
                let unread = if c.unread_count > 0 {
                    format!(" ({})", c.unread_count)
                } else {
                    String::new()
                };
                let pin = if c.pinned { "* " } else { "" };
                let preview = c.last_msg_preview.as_deref().unwrap_or("");
                ListItem::new(vec![
                    Line::from(Span::styled(
                        format!("{pin}{}{unread}", c.title),
                        Style::default().add_modifier(Modifier::BOLD),
                    )),
                    Line::from(Span::styled(
                        preview.chars().take(34).collect::<String>(),
                        Style::default().fg(Color::DarkGray),
                    )),
                ])
            })
            .collect();

        let border_style = if self.focus == FocusPane::ChatList {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let list = List::new(items)
            .block(
                Block::default()
                    .title(" Daftar Chat ")
                    .borders(Borders::ALL)
                    .border_style(border_style),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            );
        f.render_stateful_widget(list, area, &mut self.chat_state);
    }

    fn draw_conversation(&mut self, f: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(3)])
            .split(area);

        let title = self
            .active_chat_jid
            .as_deref()
            .map(|j| {
                let more = if self.has_more_messages {
                    " [g: muat lebih lama]"
                } else {
                    ""
                };
                format!(" {j}{more} ")
            })
            .unwrap_or_else(|| " Pilih chat di kiri ".to_string());

        let items: Vec<ListItem> = self
            .messages
            .iter()
            .map(|m| {
                let ts = format_ts(m.timestamp);
                let who = if m.from_me { "Saya" } else { &m.sender_jid };
                let ack = if m.from_me {
                    match m.status {
                        MessageStatus::Pending => " [.]",
                        MessageStatus::ServerAck => " [v]",
                        MessageStatus::Delivered => " [vv]",
                        MessageStatus::Read => " [vv+]",
                        MessageStatus::Error => " [!]",
                    }
                } else {
                    ""
                };
                let reply_prefix = m
                    .reply_to_id
                    .as_deref()
                    .map(|r| format!("[reply:{r}] "))
                    .unwrap_or_default();
                let line = Line::from(vec![
                    Span::styled(format!("[{ts}] "), Style::default().fg(Color::DarkGray)),
                    Span::styled(
                        format!("{who}: "),
                        Style::default().fg(if m.from_me { Color::Cyan } else { Color::Yellow }),
                    ),
                    Span::raw(format!("{reply_prefix}{}", m.body)),
                    Span::styled(ack, Style::default().fg(Color::Green)),
                ]);
                ListItem::new(line)
            })
            .collect();

        let msg_border = if self.focus == FocusPane::Messages {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let list = List::new(items)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(msg_border),
            )
            .highlight_style(Style::default().bg(Color::Rgb(35, 45, 55)));
        f.render_stateful_widget(list, rows[0], &mut self.msg_state);

        let input_title = match &self.reply_to_id {
            Some(r) => format!(" Balas ({r}) — Enter kirim, Esc batal "),
            None => " Ketik pesan (Enter untuk kirim) ".to_string(),
        };
        let input_border = if self.focus == FocusPane::Input {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let input = Paragraph::new(self.input.as_str())
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(input_title)
                    .borders(Borders::ALL)
                    .border_style(input_border),
            );
        f.render_widget(input, rows[1]);
    }

    fn draw_qr_modal(&self, f: &mut Frame, qr: &str) {
        let rendered = render_qr_unicode_with_invert(qr, self.qr_invert);
        let qr_lines: Vec<&str> = rendered.lines().collect();
        let qr_h = qr_lines.len() as u16;
        let qr_w = qr_lines
            .iter()
            .map(|l| l.chars().count())
            .max()
            .unwrap_or(50) as u16;

        let term = f.area();
        let need_w = qr_w + 2;
        let need_h = qr_h + 2;
        let area = centered_exact(need_w, need_h, term);
        f.render_widget(Clear, area);

        if term.width < need_w || term.height < need_h {
            let msg = format!(
                "Terminal terlalu kecil untuk QR ({}x{}, butuh {}x{}).\nPerbesar terminal / zoom out font, atau jalankan:\n  cargo run -p wa-ui -- pair",
                term.width, term.height, need_w, need_h
            );
            let p = Paragraph::new(msg).wrap(Wrap { trim: false }).block(
                Block::default()
                    .title(" QR Pairing — Perbesar Terminal ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Yellow)),
            );
            f.render_widget(p, area);
            return;
        }

        let p = Paragraph::new(rendered).block(
            Block::default()
                .title(" Pindai QR (Perangkat Tertaut) [i: balik warna, q: keluar] ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        );
        f.render_widget(p, area);
    }

    fn draw_search_modal(&self, f: &mut Frame) {
        let area = centered_rect(70, 65, f.area());
        f.render_widget(Clear, area);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(4)])
            .split(area);

        let query_box = Paragraph::new(self.search_query.as_str()).block(
            Block::default()
                .title(" Cari Pesan Lokal (FTS5) — Enter cari, Esc tutup ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow)),
        );
        f.render_widget(query_box, chunks[0]);

        let items: Vec<ListItem> = self
            .search_results
            .iter()
            .map(|m| {
                ListItem::new(format!(
                    "[{}] {}: {}",
                    format_ts(m.timestamp),
                    m.chat_jid,
                    m.body
                ))
            })
            .collect();
        let results = List::new(items).block(
            Block::default()
                .title(format!(" Hasil ({}) ", self.search_results.len()))
                .borders(Borders::ALL),
        );
        f.render_widget(results, chunks[1]);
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

fn normalize_jid_input(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('@') {
        trimmed.to_string()
    } else {
        let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("{digits}@s.whatsapp.net")
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

fn centered_exact(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width);
    let h = height.min(r.height);
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
