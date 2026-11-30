use jni::JNIEnv;
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jint, jstring};
use std::os::fd::RawFd;

use crate::client_android::{self, ClientCtx, LoopExit};
use crate::tun::android::provide_tun_fd;

fn ctx_from_argv(argv: Vec<String>) -> Result<ClientCtx, String> {
    let mut peer_ip = String::new();
    let mut key_port: u16 = 443;
    let mut data_port: Option<u16> = None;
    let mut mtu_size: u16 = 1410;
    let mut priv_path = String::new();
    let mut pub_path = String::new();
    let mut bucket_active = false;

    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "-c" | "--client" => { if i + 1 < argv.len() { peer_ip = argv[i+1].clone(); i += 1; } }
            "-pr" => { if i + 1 < argv.len() { priv_path = argv[i+1].clone(); i += 1; } }
            "-pu" => { if i + 1 < argv.len() { pub_path = argv[i+1].clone(); i += 1; } }
            "-kp" => { if i + 1 < argv.len() { key_port = argv[i+1].parse().map_err(|_| "bad -kp")?; i += 1; } }
            "-dp" => { if i + 1 < argv.len() { data_port = Some(argv[i+1].parse().map_err(|_| "bad -dp")?); i += 1; } }
            "-mtu" => {
                if i + 1 < argv.len() {
                    let m: u16 = argv[i+1].parse().map_err(|_| "bad -mtu")?;
                    if !(600..=1410).contains(&m) { return Err("mtu out of range 600-1410".into()); }
                    mtu_size = m; i += 1;
                }
            }
            "-x" => { bucket_active = true; }
            "-r" => { crate::log_message("[i] -r ignored on Android (split-tunnel only)"); }
            _ => {}
        }
        i += 1;
    }

    if peer_ip.is_empty() { return Err("missing -c <server_ip>".into()); }

    let cert = std::fs::read(&priv_path).map_err(|e| format!("read client key: {}", e))?;
    let srv_pub = std::fs::read(&pub_path).map_err(|e| format!("read server key: {}", e))?;

    let dp = data_port.unwrap_or_else(|| {
        1024 + (fastrand_u16() % (65535 - 1024))
    });
    let bucket_size = if bucket_active { mtu_size + 11 } else { 0 };

    Ok(ClientCtx {
        peer_ip, key_port, data_port: dp, mtu_size, bucket_active, bucket_size,
        cert, srv_pub, established_addr: String::new(), bootstrap: None,
    })
}

#[no_mangle]
pub extern "system" fn Java_com_qnyx_vpn_TunBridge_nativeHandshake<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    argv: JObjectArray<'a>,
) -> jstring {
    let argv = match read_string_array(&mut env, &argv) {
        Ok(v) => v,
        Err(e) => return err_string(&mut env, &format!("argv: {}", e)),
    };
    let ctx = match ctx_from_argv(argv) {
        Ok(c) => c,
        Err(e) => return err_string(&mut env, &e),
    };
    match client_android::handshake(ctx) {
        Ok(addr) => env.new_string(addr).unwrap().into_raw(),
        Err(e) => err_string(&mut env, &format!("FATAL:{}", e)),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_qnyx_vpn_TunBridge_nativeSetTunFd(
    _env: JNIEnv, _class: JClass, fd: jint,
) {
    provide_tun_fd(fd as RawFd);
}

#[no_mangle]
pub extern "system" fn Java_com_qnyx_vpn_TunBridge_nativeRunClientLoop<'a>(
    env: JNIEnv<'a>,
    _class: JClass<'a>,
    fd: jint,
) -> jstring {
    let result = match client_android::run_client_loop(fd as RawFd) {
        LoopExit::AddressChanged(addr) => format!("REESTABLISH:{}", addr),
        LoopExit::Fatal(msg) => format!("FATAL:{}", msg),
    };
    env.new_string(result).unwrap().into_raw()
}

fn read_string_array(env: &mut JNIEnv, arr: &JObjectArray) -> Result<Vec<String>, String> {
    let len = env.get_array_length(arr).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(len as usize);
    for idx in 0..len {
        let obj = env.get_object_array_element(arr, idx).map_err(|e| e.to_string())?;
        let s: String = env.get_string(&JString::from(obj)).map_err(|e| e.to_string())?.into();
        out.push(s);
    }
    Ok(out)
}

fn err_string(env: &mut JNIEnv, msg: &str) -> jstring {
    env.new_string(format!("FATAL:{}", msg)).unwrap().into_raw()
}

#[inline]
fn fastrand_u16() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(1)
        as u16).wrapping_mul(2654) | 1
}