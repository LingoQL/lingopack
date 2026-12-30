//! Guest init and vsock agent for the LingoPack Firecracker backend.
//!
//! The rootfs image invokes this binary as `/opt/lingopack/guest-init`.
//! It mounts proc/sys/devtmpfs, tmpfs on /tmp and /run, mounts the ext4
//! workspace drive at /workspace, then serves newline-delimited JSON requests
//! on AF_VSOCK port 5000. It never opens a network device.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("guest-init only runs on Linux microVM guests");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::{FromRawFd, RawFd};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use serde::{Deserialize, Serialize};

    const VSOCK_PORT: u32 = 5000;
    const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    #[repr(C)]
    struct SockaddrVm {
        family: u16,
        reserved1: u16,
        port: u32,
        cid: u32,
        flags: u8,
        zero: [u8; 3],
    }

    #[derive(Deserialize)]
    struct GuestRequest {
        command: Vec<String>,
        #[serde(default)]
        cwd: String,
        #[serde(default)]
        env: BTreeMap<String, String>,
    }

    #[derive(Serialize)]
    struct GuestResponse {
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        truncated: bool,
        error: Option<String>,
    }

    fn mount(source: &str, target: &str, kind: &str) -> std::io::Result<()> {
        fs::create_dir_all(target)?;
        let source = CString::new(source).unwrap();
        let target = CString::new(target).unwrap();
        let kind = CString::new(kind).unwrap();
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn mknod(path: &str, major: u32, minor: u32) {
        let c_path = CString::new(path).unwrap();
        unsafe {
            libc::mknod(
                c_path.as_ptr(),
                libc::S_IFBLK | 0o600,
                libc::makedev(major, minor),
            );
        }
    }

    fn prepare_guest_filesystem() -> Result<(), String> {
        for (source, target, kind) in [
            ("proc", "/proc", "proc"),
            ("sysfs", "/sys", "sysfs"),
            ("devtmpfs", "/dev", "devtmpfs"),
            ("tmpfs", "/tmp", "tmpfs"),
            ("tmpfs", "/run", "tmpfs"),
        ] {
            let _ = mount(source, target, kind);
        }
        for _ in 0..100 {
            if Path::new("/dev/vdb").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !Path::new("/dev/vda").exists() {
            mknod("/dev/vda", 254, 0);
        }
        if !Path::new("/dev/vdb").exists() {
            mknod("/dev/vdb", 254, 16);
        }
        if !Path::new("/dev/vdb").exists() {
            return Err("workspace block device /dev/vdb did not appear".into());
        }
        fs::create_dir_all("/workspace").map_err(|e| e.to_string())?;
        mount("/dev/vdb", "/workspace", "ext4")
            .map_err(|e| format!("mount /workspace failed: {e}"))?;
        Ok(())
    }

    fn read_bounded<R: Read + Send + 'static>(
        mut reader: R,
    ) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut truncated = false;
            let mut chunk = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
                        if room >= n {
                            kept.extend_from_slice(&chunk[..n]);
                        } else {
                            if room > 0 {
                                kept.extend_from_slice(&chunk[..room]);
                            }
                            truncated = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            (kept, truncated)
        })
    }

    fn safe_cwd(cwd: &str) -> Result<PathBuf, String> {
        let relative = Path::new(cwd);
        if relative.is_absolute() {
            return Err("cwd must be relative to /workspace".into());
        }
        for component in relative.components() {
            if !matches!(component, Component::Normal(_) | Component::CurDir) {
                return Err("cwd escapes /workspace".into());
            }
        }
        Ok(Path::new("/workspace").join(relative))
    }

    fn execute(request: GuestRequest) -> GuestResponse {
        if request.command.is_empty() {
            return GuestResponse {
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                error: Some("command is empty".into()),
            };
        }
        let cwd = match safe_cwd(&request.cwd) {
            Ok(path) => path,
            Err(error) => {
                return GuestResponse {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    error: Some(error),
                }
            }
        };
        let mut command = Command::new(&request.command[0]);
        command
            .args(&request.command[1..])
            .current_dir(&cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.env("PATH", PATH);
        command.env("HOME", "/workspace/.lingopack/home");
        command.env("TMPDIR", "/workspace/.lingopack/tmp");
        for (key, value) in request.env {
            command.env(key, value);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return GuestResponse {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    error: Some(format!("spawn failed: {error}")),
                }
            }
        };
        let out_thread = child.stdout.take().map(read_bounded);
        let err_thread = child.stderr.take().map(read_bounded);
        let status = child.wait();
        unsafe { while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {} }
        let (out, out_truncated) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
        let (err, err_truncated) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
        match status {
            Ok(status) => GuestResponse {
                exit_code: status.code(),
                stdout: String::from_utf8_lossy(&out).to_string(),
                stderr: String::from_utf8_lossy(&err).to_string(),
                truncated: out_truncated || err_truncated,
                error: None,
            },
            Err(error) => GuestResponse {
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                error: Some(format!("wait failed: {error}")),
            },
        }
    }

    fn handle_connection(fd: RawFd) {
        let stream = unsafe { File::from_raw_fd(fd) };
        let mut writer = match stream.try_clone() {
            Ok(file) => file,
            Err(_) => return,
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let response = match serde_json::from_str::<GuestRequest>(line.trim_end()) {
                Ok(request) => execute(request),
                Err(error) => GuestResponse {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    error: Some(format!("invalid request: {error}")),
                },
            };
            let encoded = serde_json::to_string(&response)
                .unwrap_or_else(|_| "{\"error\":\"serialization failed\"}".into());
            if writer.write_all(encoded.as_bytes()).is_err()
                || writer.write_all(b"\n").is_err()
                || writer.flush().is_err()
            {
                return;
            }
        }
    }

    pub fn run() {
        if let Err(error) = prepare_guest_filesystem() {
            eprintln!("guest-init filesystem setup failed: {error}");
            std::process::exit(1);
        }
        let _ = fs::create_dir_all("/workspace/.lingopack/home");
        let _ = fs::create_dir_all("/workspace/.lingopack/tmp");
        let _ = fs::create_dir_all("/dev");
        let _ = fs::write(Path::new("/proc/sys/kernel/panic"), "1");
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            eprintln!("vsock socket failed: {}", std::io::Error::last_os_error());
            std::process::exit(1);
        }
        let address = SockaddrVm {
            family: libc::AF_VSOCK as u16,
            reserved1: 0,
            port: VSOCK_PORT,
            cid: u32::MAX,
            flags: 0,
            zero: [0; 3],
        };
        let bind_rc = unsafe {
            libc::bind(
                fd,
                (&address as *const SockaddrVm).cast(),
                std::mem::size_of::<SockaddrVm>() as u32,
            )
        };
        if bind_rc < 0 {
            eprintln!("vsock bind failed: {}", std::io::Error::last_os_error());
            std::process::exit(1);
        }
        if unsafe { libc::listen(fd, 8) } < 0 {
            eprintln!("vsock listen failed");
            std::process::exit(1);
        }
        loop {
            let client = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            if client < 0 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            std::thread::spawn(move || handle_connection(client));
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}
