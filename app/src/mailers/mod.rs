pub mod contact;
pub mod counting;
pub mod human_review;
pub mod magic_link;
pub mod waitlist;

use std::sync::Arc;

use async_trait::async_trait;
use lettre::{
    address::AddressError,
    message::{Mailbox, MultiPart},
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

use crate::config::{AppEnv, Config, ConfigError};

#[derive(Clone, Debug, Default)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub text: String,
    /// HTML alternative to `text`.
    pub html: Option<String>,
    /// Sent as Resend's `Idempotency-Key`: a retried send is delivered once.
    pub idempotency_key: Option<String>,
    /// Reply-To address; never the To.
    pub reply_to: Option<String>,
    /// The recipient's unsubscribe URL. Sent as `List-Unsubscribe` (and its one-click form), so
    /// a mail client offers its own unsubscribe; the footer link stays for clients that do not.
    pub list_unsubscribe: Option<String>,
}

/// Branded HTML for a text mail: each non-empty line becomes a paragraph. The `button`
/// (label, trusted url) is always supplied by the caller, never read from the text; a line that
/// is exactly that url, or ends in `: <url>`, loses it (a short leftover label is dropped).
/// Everything is escaped by the template.
pub fn branded(heading: &str, text: &str, button: Option<(&str, &str)>) -> String {
    let paragraphs = text
        .lines()
        .map(|l| {
            let l = l.trim();
            let Some((_, url)) = button else {
                return l.to_owned();
            };
            if l == url {
                return String::new();
            }
            match l
                .strip_suffix(url)
                .and_then(|h| h.trim_end().strip_suffix(':'))
            {
                Some(head) if head.len() < 40 => String::new(),
                Some(head) => format!("{head}."),
                None => l.to_owned(),
            }
        })
        .filter(|l| !l.is_empty())
        .collect();
    opsagent_deliver::render_notice(&opsagent_deliver::NoticeEmail {
        preheader: heading.into(),
        heading: heading.into(),
        paragraphs,
        button: button.map(|(l, u)| (l.to_owned(), u.to_owned())),
        footnote: None,
        unsubscribe_url: None,
        code: None,
    })
}

/// Branded HTML for a text mail whose blank lines separate blocks: the lines inside a block stay
/// on their own lines (one paragraph, `white-space: pre-line`), so a run of counts reads as one
/// ordered list instead of a full paragraph per number. No button: callers needing one use
/// `branded`, which keeps a paragraph per line so a list line's url can become a link.
pub fn branded_blocks(heading: &str, text: &str) -> String {
    let blocks = text
        .split("\n\n")
        .map(|block| {
            block
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|block| !block.is_empty())
        .collect();
    opsagent_deliver::render_notice(&opsagent_deliver::NoticeEmail {
        preheader: heading.into(),
        heading: heading.into(),
        paragraphs: blocks,
        button: None,
        footnote: None,
        unsubscribe_url: None,
        code: None,
    })
}

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, mail: Mail) -> std::result::Result<(), String>;
}

/// Local default when neither `MAILER_SMTP_URL` nor `RESEND_API_KEY` is set: logs the recipient only.
/// The subject can carry a sign-in code and the body a magic-link or invite token, so it is emitted at debug in debug builds only.
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, mail: Mail) -> std::result::Result<(), String> {
        tracing::info!(to = %mail.to, "mail not sent (no MAILER_SMTP_URL or RESEND_API_KEY)");
        // Development-only: the body holds a token. Compiled out of release builds.
        #[cfg(debug_assertions)]
        tracing::debug!(to = %mail.to, body = %mail.text, "mail body (development only)");
        Ok(())
    }
}

/// Test double that records every mail.
#[cfg(feature = "test-support")]
#[derive(Default)]
pub struct CaptureMailer(std::sync::Mutex<Vec<Mail>>);

#[cfg(feature = "test-support")]
impl CaptureMailer {
    pub fn sent(&self) -> Vec<Mail> {
        self.0.lock().unwrap().clone()
    }
}

#[cfg(feature = "test-support")]
#[async_trait]
impl Mailer for CaptureMailer {
    async fn send(&self, mail: Mail) -> std::result::Result<(), String> {
        self.0.lock().unwrap().push(mail);
        Ok(())
    }
}

/// Test double whose every send fails.
#[cfg(feature = "test-support")]
pub struct FailingMailer;

#[cfg(feature = "test-support")]
#[async_trait]
impl Mailer for FailingMailer {
    async fn send(&self, _: Mail) -> std::result::Result<(), String> {
        Err("mail down".into())
    }
}

pub struct ResendMailer {
    key: String,
    from: String,
    http: reqwest::Client,
}

fn resend_body(from: &str, mail: &Mail) -> serde_json::Value {
    let mut body = serde_json::json!({
        "from": from, "to": [&mail.to], "subject": &mail.subject, "text": &mail.text
    });
    if let Some(html) = &mail.html {
        body["html"] = html.as_str().into();
    }
    if let Some(r) = &mail.reply_to {
        body["reply_to"] = serde_json::json!([r]);
    }
    if let Some(url) = &mail.list_unsubscribe {
        body["headers"] = serde_json::json!({
            "List-Unsubscribe": format!("<{url}>"),
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        });
    }
    body
}

#[async_trait]
impl Mailer for ResendMailer {
    async fn send(&self, mail: Mail) -> std::result::Result<(), String> {
        let body = resend_body(&self.from, &mail);
        let mut req = self
            .http
            .post("https://api.resend.com/emails")
            .bearer_auth(&self.key)
            .json(&body);
        if let Some(k) = &mail.idempotency_key {
            req = req.header("Idempotency-Key", k);
        }
        let res = req.send().await.map_err(|e| e.to_string())?;
        if !res.status().is_success() {
            // The status alone: the response body can quote the recipient.
            tracing::warn!(
                error_code = "mail_refused",
                status = res.status().as_u16(),
                "resend refused mail"
            );
        }
        res.error_for_status()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// SMTP (plain, no TLS) for local delivery to mailpit (`MAILER_SMTP_URL=smtp://localhost:1025`).
/// shortcut: no STARTTLS/TLS features compiled in; enable lettre's rustls features if a real relay is needed.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    pub fn new(url: &str, from: &str) -> std::result::Result<Self, String> {
        Ok(Self {
            transport: AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
                .map_err(|e| e.to_string())?
                .build(),
            from: from.parse().map_err(|e: AddressError| e.to_string())?,
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: Mail) -> std::result::Result<(), String> {
        let b = Message::builder()
            .from(self.from.clone())
            .to(mail.to.parse().map_err(|e: AddressError| e.to_string())?)
            .subject(mail.subject);
        let b = match &mail.reply_to {
            Some(r) => b.reply_to(r.parse().map_err(|e: AddressError| e.to_string())?),
            None => b,
        };
        let msg = match mail.html {
            Some(html) => b.multipart(MultiPart::alternative_plain_html(mail.text, html)),
            None => b.body(mail.text),
        }
        .map_err(|e| e.to_string())?;
        self.transport
            .send(msg)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Which mailer the environment asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum MailerChoice {
    Smtp(String),
    Resend(String),
    Log,
}

/// True when the SMTP URL's host is `localhost`, `127.0.0.1` or `::1`; unparseable is false.
fn is_loopback(url: &str) -> bool {
    reqwest::Url::parse(url)
        .is_ok_and(|u| matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
}

/// `MAILER_SMTP_URL` wins (local mailpit; production allows only a loopback relay), then `RESEND_API_KEY`; otherwise the log mailer,
/// which production refuses. Empty values count as unset.
pub fn choose(
    smtp_url: Option<String>,
    resend_key: Option<String>,
    production: bool,
) -> Result<MailerChoice, ConfigError> {
    let set = |v: Option<String>| v.filter(|s| !s.is_empty());
    match (set(smtp_url), set(resend_key)) {
        (Some(url), _) if production && !is_loopback(&url) => Err(ConfigError::Invalid {
            name: "MAILER_SMTP_URL",
            reason: "must point at a loopback host in production (plain SMTP, no TLS)".into(),
        }),
        (Some(url), _) => Ok(MailerChoice::Smtp(url)),
        (None, Some(key)) => Ok(MailerChoice::Resend(key)),
        _ if production => Err(ConfigError::Missing(vec!["RESEND_API_KEY"])),
        _ => Ok(MailerChoice::Log),
    }
}

/// `SmtpMailer::new`, with each error reported under its own variable.
fn smtp(url: &str, from: &str) -> Result<SmtpMailer, ConfigError> {
    let invalid = |name, reason| ConfigError::Invalid { name, reason };
    from.parse::<Mailbox>()
        .map_err(|e| invalid("MAIL_FROM", e.to_string()))?;
    SmtpMailer::new(url, from).map_err(|reason| invalid("MAILER_SMTP_URL", reason))
}

/// The mailer for `config`'s environment. Its own variables (`MAIL_FROM`, `MAILER_SMTP_URL`,
/// `RESEND_API_KEY`) are read here, not in `Config`.
pub fn from_config(config: &Config) -> Result<Arc<dyn Mailer>, ConfigError> {
    let production = config.env == AppEnv::Production;
    let env = |k: &str| std::env::var(k).ok();
    let from = env("MAIL_FROM").unwrap_or_else(|| "OpsAgent <info@opsagent.dev>".into());
    Ok(
        match choose(env("MAILER_SMTP_URL"), env("RESEND_API_KEY"), production)? {
            MailerChoice::Smtp(url) => Arc::new(smtp(&url, &from)?),
            MailerChoice::Resend(key) => Arc::new(ResendMailer {
                key,
                from,
                http: reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(15))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| ConfigError::Invalid {
                        name: "RESEND_API_KEY",
                        reason: e.to_string(),
                    })?,
            }),
            MailerChoice::Log => Arc::new(LogMailer),
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_mailer_sends_branded_escaped_html() {
        use crate::mailers::{contact::*, human_review::*, magic_link::*, waitlist::*};
        let link = "https://w.io/a?x=1&y=2";
        let ml = magic_link("a@b.io", link, "123456");
        let h = ml.html.as_deref().unwrap();
        assert!(
            h.contains("OpsAgent") && h.contains("https://w.io/a?x=1&#38;y=2"),
            "{h}"
        );
        assert!(
            !h.contains("Sign in to OpsAgent:"),
            "link line left as text"
        );
        assert!(
            h.contains("123456") && !h.contains("code: 123456"),
            "code in its own paragraph"
        );
        for m in [
            invite("a@b.io", "Acme", (Some("Ann"), "ann@b.io"), link),
            recipient_confirm("a@b.io", "Acme", link),
        ] {
            let h = m.html.as_deref().unwrap();
            assert!(
                h.contains("OpsAgent") && h.contains("href=\"https://w.io/a?x=1&#38;y=2\""),
                "{h}"
            );
        }
        assert!(waitlist_verify("a@b.io", "https://w.io/v#t")
            .html
            .unwrap()
            .contains("OpsAgent"));
        let c = contact_forward(
            "t@x.io",
            &ContactForward {
                name: "A",
                email: "v@x.io",
                topic: "general",
                message: "<img src=x>",
            },
        );
        let h = c.html.unwrap();
        assert!(!h.contains("<img src=x>") && h.contains("&#60;img"), "{h}");
        let n = Notice {
            org_name: "Org",
            org_slug: "org",
            requester: "r@x.io",
            kind: opsagent_core::human_review::ReviewKind::Finding,
            price_cents: 9900,
            label: "L",
            reference: "ref",
            note: Some("<b>hi</b>"),
        };
        for m in [founder_notice("f@x.io", &n), confirmation(&n)] {
            let h = m.html.unwrap();
            assert!(h.contains("OpsAgent") && !h.contains("<b>hi</b>"));
        }
    }

    #[test]
    fn branded_turns_the_first_url_into_the_button() {
        let h = branded(
            "T",
            "Your trial ends.\n\nManage billing: https://w.io/s/billing",
            Some(("Manage billing", "https://w.io/s/billing")),
        );
        assert!(h.contains("https://w.io/s/billing") && h.contains("Your trial ends."));
        assert!(!h.contains("Manage billing:"));
    }

    #[test]
    fn an_unsubscribe_url_becomes_the_one_click_header() {
        let mail = Mail {
            to: "a@b.io".into(),
            subject: "s".into(),
            text: "t".into(),
            list_unsubscribe: Some("https://w.io/unsubscribe/t".into()),
            ..Default::default()
        };
        let body = resend_body("OpsAgent <info@opsagent.dev>", &mail);
        assert_eq!(
            body["headers"]["List-Unsubscribe"],
            "<https://w.io/unsubscribe/t>"
        );
        assert_eq!(
            body["headers"]["List-Unsubscribe-Post"],
            "List-Unsubscribe=One-Click"
        );
        // Nothing to unsubscribe from: no header at all.
        assert!(resend_body("f", &Mail::default()).get("headers").is_none());
    }

    #[test]
    fn branded_blocks_keep_a_count_block_on_its_own_lines() {
        // The operator notice's counts: one paragraph for the block, not one per number.
        let h = branded_blocks(
            "T",
            "Week: new orgs by source: none\n\nIn the last 7 days:\n\nSign-ups: 0.\nDead jobs: 0\nFailed runs: 0\n\nDetails are in the logs.",
        );
        assert!(
            h.contains("Sign-ups: 0.\nDead jobs: 0\nFailed runs: 0"),
            "{h}"
        );
        assert_eq!(h.matches("white-space:pre-line").count(), 4, "{h}");
    }

    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn log_mailer_at_info_never_logs_the_token_or_code() {
        let buf = Buf(Arc::default());
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer({
                let b = buf.clone();
                move || b.clone()
            })
            .finish();
        let _g = tracing::subscriber::set_default(sub);
        LogMailer
            .send(Mail {
                to: "a@example.com".into(),
                subject: "Your OpsAgent sign-in code: 424242".into(),
                text: "https://x.test/auth/callback?token=SECRET123".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("a@example.com"), "{out}");
        assert!(!out.contains("424242"), "{out}");
        assert!(!out.contains("SECRET123"), "{out}");
    }

    #[test]
    fn resend_body_carries_reply_to_only_when_set() {
        let mut m = Mail {
            to: "t@x.io".into(),
            reply_to: Some("v@x.io".into()),
            ..Default::default()
        };
        assert_eq!(
            resend_body("f@x.io", &m)["reply_to"],
            serde_json::json!(["v@x.io"])
        );
        m.reply_to = None;
        assert!(resend_body("f@x.io", &m).get("reply_to").is_none());
    }

    fn s(v: &str) -> Option<String> {
        Some(v.into())
    }

    #[test]
    fn smtp_url_selects_smtp_even_with_resend_key() {
        let c = choose(s("smtp://localhost:1025"), s("re_x"), false).unwrap();
        assert_eq!(c, MailerChoice::Smtp("smtp://localhost:1025".into()));
    }

    #[test]
    fn resend_then_log_then_production_refusal() {
        assert_eq!(
            choose(s(""), s("re_x"), false).unwrap(),
            MailerChoice::Resend("re_x".into())
        );
        assert_eq!(choose(None, None, false).unwrap(), MailerChoice::Log);
        assert!(choose(None, None, true).is_err());
    }

    #[test]
    fn production_smtp_only_on_loopback() {
        assert!(choose(s("smtp://user:pass@mail.example.com"), s("re_x"), true).is_err());
        for url in [
            "smtp://127.0.0.1:1025",
            "smtp://localhost:1025",
            "smtp://[::1]:1025",
        ] {
            assert_eq!(
                choose(s(url), None, true).unwrap(),
                MailerChoice::Smtp(url.into())
            );
        }
        let remote = "smtp://user:pass@mail.example.com";
        assert_eq!(
            choose(s(remote), None, false).unwrap(),
            MailerChoice::Smtp(remote.into())
        );
    }

    #[test]
    fn bad_mail_from_is_reported_as_mail_from() {
        let err = |r: Result<SmtpMailer, ConfigError>| match r {
            Err(ConfigError::Invalid { name, .. }) => name,
            _ => "ok",
        };
        assert_eq!(
            err(smtp("smtp://localhost:1025", "not an address")),
            "MAIL_FROM"
        );
        assert_eq!(
            err(smtp("ftp://x", "OpsAgent <info@opsagent.dev>")),
            "MAILER_SMTP_URL"
        );
        assert_eq!(
            err(smtp(
                "smtp://localhost:1025",
                "OpsAgent <info@opsagent.dev>"
            )),
            "ok"
        );
    }

    #[test]
    fn smtp_mailer_parses_url_and_from() {
        assert!(SmtpMailer::new("smtp://localhost:1025", "OpsAgent <info@opsagent.dev>").is_ok());
        assert!(SmtpMailer::new("smtp://localhost:1025", "not an address").is_err());
    }
}
