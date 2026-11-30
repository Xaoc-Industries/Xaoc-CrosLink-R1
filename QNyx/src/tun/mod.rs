#[cfg(target_os = "android")]
pub mod android;
#[cfg(target_os = "android")]
mod jni_bridge;

#[cfg(target_os = "android")]
pub use android::{create_tun, set_mtu};

#[cfg(target_os = "android")]
pub(crate) use android::provide_tun_fd;

#[cfg(not(target_os = "android"))]
#[cfg(not(target_os = "qnx"))]
mod linux;
#[cfg(not(target_os = "android"))]
#[cfg(not(target_os = "qnx"))]
pub use linux::{create_tun, set_mtu};

#[cfg(target_os = "qnx")]
mod qnx;
#[cfg(target_os = "qnx")]
pub use qnx::{create_tun, set_mtu};
#[cfg(target_os = "qnx")]
pub(crate) use qnx::vnet;

#[cfg(not(target_os = "qnx"))]
pub(crate) mod vnet;