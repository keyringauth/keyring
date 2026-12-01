//! The contract app's mailer, which keeps every email it's given in a file
//! next to the database, one JSON object a line, for the mail hook to read
//! back, as the PHP contract app's listener on `MessageSent` does. Nothing
//! leaves the app.

use std::io::Write;
use std::path::PathBuf;

use laravel::mail::{Email, SentMessage, Transport};
use serde_json::json;

/// Where the mail is kept: the database's file with `.mail` after it.
pub fn path() -> PathBuf {
    let database = std::env::var("KEYRING_CONTRACT_DATABASE").unwrap_or_else(|_| {
        std::env::temp_dir()
            .join("keyring-contract")
            .display()
            .to_string()
    });

    PathBuf::from(format!("{database}.mail"))
}

pub struct Capture;

impl Transport for Capture {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        let line = json!({
            "to": email.to().iter().map(|address| address.email().to_lowercase()).collect::<Vec<_>>(),
            "subject": email.subject(),
            "text": email.text(),
            "html": email.html(),
        });

        // One write of the whole line, one email at a time, so two sent at
        // once never interleave.
        static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let line = format!("{line}\n");
        let _writing = WRITING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path())
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .map_err(|error| laravel::Error::msg(error.to_string()))?;

        Ok(SentMessage::default())
    }
}
