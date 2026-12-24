use anyhow::{Context as _, Result};
#[cfg(unix)]
use clash_verge_dsm::auth;
use clash_verge_dsm::{build_router, state::AppState};
use std::{env, path::PathBuf, sync::Arc};

#[cfg(unix)]
fn lookup_http_gid() -> Option<libc::gid_t> {
    use std::ffi::CString;
    let name = CString::new("http").ok()?;
    // SAFETY: getgrnam is called during single-threaded startup setup with a valid C string.
    let grp_ptr = unsafe { libc::getgrnam(name.as_ptr()) };
    if grp_ptr.is_null() {
        None
    } else {
        Some(unsafe { (*grp_ptr).gr_gid })
    }
}

#[cfg(unix)]
fn apply_http_group_access(path: &std::path::Path, group_mode: u32, fallback_mode: u32) {
    use std::{ffi::CString, os::unix::ffi::OsStrExt as _, os::unix::fs::PermissionsExt as _};
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(group_mode));
    let mut chowned = false;
    if let Some(http_gid) = lookup_http_gid()
        && let Ok(c_path) = CString::new(path.as_os_str().as_bytes())
    {
        // SAFETY: c_path is a valid NUL-terminated path; -1 (uid_t::MAX) preserves current owner UID.
        let rc = unsafe { libc::chown(c_path.as_ptr(), libc::uid_t::MAX, http_gid) };
        if rc == 0 {
            chowned = true;
        }
    }
    if !chowned && fallback_mode != group_mode {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(fallback_mode));
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let data_dir = env::var("VERGE_DATA_DIR")
        .or_else(|_| env::var("SYNOPKG_PKGVAR"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/packages/clash-verge/var"));

    let bin_dir = env::var("VERGE_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::var("SYNOPKG_PKGDEST")
                .map(|p| PathBuf::from(p).join("bin"))
                .unwrap_or_else(|_| PathBuf::from("/var/packages/clash-verge/target/bin"))
        });

    eprintln!(
        "[verge-dsm-daemon] Bootstrapping data_dir={} bin_dir={}",
        data_dir.display(),
        bin_dir.display()
    );

    let state = AppState::bootstrap(data_dir.clone(), bin_dir).await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // 0711 allows DSM synoscgi (http) to traverse into var/ to reach verge.sock and .cgi-ipc.secret
        // without allowing any other user to list profiles/ or config files.
        let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o711));

        let secret = auth::init_cgi_ipc_secret();
        let secret_path = data_dir.join(".cgi-ipc.secret");
        let _ = std::fs::write(&secret_path, secret.as_bytes());
        apply_http_group_access(&secret_path, 0o640, 0o600);
    }

    let app = build_router(Arc::clone(&state));

    #[cfg(unix)]
    {
        let sock_path = env::var("VERGE_SOCKET_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("verge.sock"));

        let _ = tokio::fs::remove_file(&sock_path).await;
        let listener = tokio::net::UnixListener::bind(&sock_path)
            .with_context(|| format!("failed to bind Unix socket {}", sock_path.display()))?;

        // Prefer 0660 owned by <package>:http (via conf/privilege join-groupname: http);
        // fall back to 0666 if http group chown isn't permitted (auth middleware still guards all routes).
        apply_http_group_access(&sock_path, 0o660, 0o666);

        eprintln!(
            "[verge-dsm-daemon] Listening on Unix socket {} (mixed proxy port :{})",
            sock_path.display(),
            state.current_mixed_port().await
        );

        let shutdown_state = Arc::clone(&state);
        let sock_cleanup = sock_path.clone();
        let secret_cleanup = data_dir.join(".cgi-ipc.secret");
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                wait_for_shutdown_signal().await;
                eprintln!("[verge-dsm-daemon] Shutting down Mihomo sidecar...");
                shutdown_state.mihomo.stop().await;
                let _ = tokio::fs::remove_file(&sock_cleanup).await;
                let _ = tokio::fs::remove_file(&secret_cleanup).await;
            })
            .await?;
    }

    #[cfg(not(unix))]
    {
        let tcp_addr =
            env::var("VERGE_DEV_TCP").unwrap_or_else(|_| "127.0.0.1:19099".to_owned());
        let listener = tokio::net::TcpListener::bind(&tcp_addr)
            .await
            .with_context(|| format!("failed to bind dev TCP {tcp_addr}"))?;
        eprintln!(
            "[verge-dsm-daemon] Dev mode listening on {tcp_addr} (mixed proxy port :{})",
            state.current_mixed_port().await
        );

        let shutdown_state = Arc::clone(&state);
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                wait_for_shutdown_signal().await;
                shutdown_state.mihomo.stop().await;
            })
            .await?;
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {},
            _ = sigint.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
