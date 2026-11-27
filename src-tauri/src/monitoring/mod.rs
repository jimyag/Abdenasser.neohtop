//! System monitoring functionality
//!
//! This module provides types and functionality for monitoring system resources
//! and processes. It includes process monitoring, system statistics collection,
//! and data structures for representing system state.

mod gpu_process_monitor;
mod port_monitor;
pub use port_monitor::collect_ports_by_pid;
mod process_monitor;
#[cfg(target_os = "macos")]
mod process_network;
pub use gpu_process_monitor::GpuProcessMonitor;
#[cfg(target_os = "macos")]
pub use process_network::ProcessNetwork;
mod system_monitor;
mod types;

pub use process_monitor::ProcessMonitor;
pub use system_monitor::SystemMonitor;
pub use types::*; // Re-export all types
