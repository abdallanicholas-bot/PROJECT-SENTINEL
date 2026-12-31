//! Startup entries, services, settings and open files. The readers are specific to each system.
#[cfg(unix)]
pub use super::unix::startup::{config_state, entries, file_users, sensitive_files, services};
#[cfg(windows)]
pub use super::win_startup::{config_state, entries, file_users, sensitive_files, services};

/// Windows stores 02/06 for enabled and 03/07 for disabled in the first byte.
pub fn approved_state(bytes: &[u8]) -> Option<bool> {
    bytes.first().map(|b| b & 1 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_state_byte() {
        assert_eq!(approved_state(&[2, 0, 0]), Some(true));
        assert_eq!(approved_state(&[3, 0, 0]), Some(false));
        assert_eq!(approved_state(&[]), None);
    }
}
