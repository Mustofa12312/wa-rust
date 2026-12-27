use tracing::debug;

/// Sends a Linux desktop notification via D-Bus (`notify-rust`).
/// Fails silently on headless terminals or environments without a notification daemon.
pub fn send_desktop_notification(sender: &str, body: &str) {
    let summary = format!("WhatsApp · {sender}");
    let preview: String = body.chars().take(120).collect();
    if let Err(e) = notify_rust::Notification::new()
        .summary(&summary)
        .body(&preview)
        .appname("wa-rust")
        .timeout(notify_rust::Timeout::Milliseconds(4000))
        .show()
    {
        debug!("D-Bus notification skipped: {e}");
    }
}
