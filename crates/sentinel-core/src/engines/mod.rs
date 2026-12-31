//! Engines that turn collected data into findings. All of them are pure or own only their
//! in-memory state, so they can be tested without Windows.
pub mod behavior;
pub mod correlate;
pub mod health;
pub mod identity;
pub mod own;
pub mod performance;
pub mod report;
pub mod risk;
pub mod rules;
pub mod selfupdate;
pub mod snapshot;
pub mod updates;
pub mod version;
pub mod vuln;
