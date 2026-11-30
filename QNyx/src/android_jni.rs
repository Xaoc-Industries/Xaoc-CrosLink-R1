use std::ffi::c_void;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use jni::objects::{GlobalRef, JClass, JValue};
use jni::sys::{jint, JNI_VERSION_1_6};
use jni::{JNIEnv, JavaVM};

use crate::log_message;

static VM: OnceLock<JavaVM> = OnceLock::new();
static TUN_CLASS: OnceLock<GlobalRef> = OnceLock::new();

pub fn init_vm(vm: JavaVM) {
    let _ = VM.set(vm);
}

#[no_mangle]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    if let Ok(mut env) = vm.get_env() {
        if let Ok(class) = env.find_class("com/qnyx/vpn/TunBridge") {
            if let Ok(global) = env.new_global_ref(&class) {
                let _ = TUN_CLASS.set(global);
            }
        }
    }
    init_vm(vm);
    JNI_VERSION_1_6
}

pub fn protect_fd(fd: RawFd) -> bool {
    let Some(vm) = VM.get() else {
        log_message("[-] protect_fd: JNI_OnLoad never ran, no JavaVM");
        return false;
    };
    let mut env = match vm.attach_current_thread() {
        Ok(e) => e,
        Err(e) => {
            log_message(&format!("[-] protect_fd: thread attach failed: {}", e));
            return false;
        }
    };
    let called = match TUN_CLASS.get() {
        Some(global) => match env.new_local_ref(global.as_obj()) {
            Ok(obj) => {
                let class = JClass::from(obj);
                env.call_static_method(&class, "protectSocket", "(I)Z", &[JValue::Int(fd as jint)])
            }
            Err(e) => Err(e),
        },
        None => env.call_static_method(
            "com/qnyx/vpn/TunBridge",
            "protectSocket",
            "(I)Z",
            &[JValue::Int(fd as jint)],
        ),
    };
    match called {
        Ok(v) => match v.z() {
            Ok(true) => true,
            Ok(false) => {
                log_message(&format!("[-] VpnService.protect({}) returned false", fd));
                false
            }
            Err(e) => {
                log_message(&format!("[-] protect_fd: bad return type: {}", e));
                false
            }
        },
        Err(e) => {
            let _ = env.exception_clear();
            log_message(&format!("[-] protect_fd: upcall failed: {}", e));
            false
        }
    }
}

static STOP: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn should_stop() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub fn reset_stop() {
    STOP.store(false, Ordering::SeqCst);
}

pub fn stoppable_sleep(total: Duration) -> bool {
    for _ in 0..total.as_secs() {
        if should_stop() {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let rem = total.subsec_millis();
    if rem > 0 {
        std::thread::sleep(Duration::from_millis(rem as u64));
    }
    !should_stop()
}

#[no_mangle]
pub extern "system" fn Java_com_qnyx_vpn_TunBridge_nativeStop(_env: JNIEnv, _this: JClass) {
    log_message("[*] nativeStop: disconnect requested");
    STOP.store(true, Ordering::SeqCst);
}