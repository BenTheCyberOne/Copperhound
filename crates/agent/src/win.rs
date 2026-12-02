//! [`Probe`] on the Win32 network APIs (netapi32, advapi32, ws2_32).
//!
//! * sessions: `NetSessionEnum` level 10 (any domain user may call it unless
//!   the server's SrvsvcSessionInfo permissions were hardened);
//! * logged-on users: `NetWkstaUserEnum` level 1 (local administrators);
//! * local groups: `NetLocalGroupGetMembers` level 2 over SAMR (local
//!   administrators on Windows 10 1607 / Server 2016 and later, unless the
//!   "Network access: Restrict clients allowed to make remote calls to SAM"
//!   policy allows the agent's account);
//! * names: `LookupAccountNameW` / `LookupAccountSidW` through the agent
//!   host's domain controller, `GetNameInfoW` for reverse DNS.

use crate::{CallError, Probe, RawLogon, RawMember, RawSession, SidType};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupGetMembers, NetWkstaUserEnum, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NERR_Success,
    WKSTA_USER_INFO_1,
};
use windows_sys::Win32::Networking::WinSock::{GetNameInfoW, WSAStartup, NI_MAXHOST, NI_NAMEREQD, SOCKADDR, WSADATA};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::Storage::FileSystem::{NetSessionEnum, SESSION_INFO_10};

/// Win32 probe. `timeout`: SMB port check.
pub struct WinProbe {
    pub timeout: Duration,
}

impl Default for WinProbe {
    fn default() -> Self {
        WinProbe { timeout: Duration::from_millis(1500) }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// # Safety
/// `p` is null or a NUL-terminated UTF-16 string.
unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

fn unc(host: &str) -> Vec<u16> {
    wide(&format!("\\\\{host}"))
}

fn call_error(code: u32) -> CallError {
    if code == ERROR_ACCESS_DENIED {
        return CallError::AccessDenied;
    }
    let text = match code {
        53 => "network path not found",
        1722 => "RPC server unavailable",
        1726 => "remote procedure call failed",
        2221 => "user name not found",
        1376 => "local group not found",
        _ => "",
    };
    CallError::Other(code, text.into())
}

/// Read every page of a NetApi enumeration. `call(&mut buf, &mut read,
/// &mut total)` performs one call with the caller's resume handle.
fn enumerate<T, R>(mut call: impl FnMut(*mut *mut u8, *mut u32, *mut u32) -> u32, mut map: impl FnMut(&T) -> R) -> Result<Vec<R>, CallError> {
    let mut out = Vec::new();
    loop {
        let mut buf: *mut u8 = null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let rc = call(&mut buf, &mut read, &mut total);
        if rc == NERR_Success || rc == ERROR_MORE_DATA {
            if !buf.is_null() {
                // SAFETY: on success the API returns `read` structures of type T.
                let rows = unsafe { std::slice::from_raw_parts(buf as *const T, read as usize) };
                out.extend(rows.iter().map(&mut map));
                unsafe { NetApiBufferFree(buf as *const _) };
            }
            if rc == NERR_Success {
                return Ok(out);
            }
        } else {
            if !buf.is_null() {
                unsafe { NetApiBufferFree(buf as *const _) };
            }
            return Err(call_error(rc));
        }
    }
}

/// # Safety
/// `sid` is a valid SID pointer.
unsafe fn sid_string(sid: PSID) -> Option<String> {
    let mut s: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut s) == 0 {
        return None;
    }
    let out = from_wide(s);
    LocalFree(s as _);
    Some(out)
}

/// `(name, domain, use)` of a SID, looked up on `system` (None = local DC).
fn lookup_sid(system: Option<&str>, sid: &str) -> Option<(String, String, SID_NAME_USE)> {
    let mut psid: PSID = null_mut();
    let w = wide(sid);
    // SAFETY: valid NUL-terminated input; the SID is freed with LocalFree.
    unsafe {
        if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
            return None;
        }
        let sys = system.map(unc);
        let sysp = sys.as_ref().map_or(null(), |s| s.as_ptr());
        let (mut n, mut d) = (256u32, 256u32);
        let (mut name, mut dom) = (vec![0u16; 256], vec![0u16; 256]);
        let mut use_: SID_NAME_USE = 0;
        let mut ok = LookupAccountSidW(sysp, psid, name.as_mut_ptr(), &mut n, dom.as_mut_ptr(), &mut d, &mut use_);
        if ok == 0 && windows_sys::Win32::Foundation::GetLastError() == ERROR_INSUFFICIENT_BUFFER {
            name = vec![0u16; n as usize];
            dom = vec![0u16; d as usize];
            ok = LookupAccountSidW(sysp, psid, name.as_mut_ptr(), &mut n, dom.as_mut_ptr(), &mut d, &mut use_);
        }
        LocalFree(psid as _);
        (ok != 0).then(|| (from_wide(name.as_ptr()), from_wide(dom.as_ptr()), use_))
    }
}

/// English names, used when the localized name cannot be looked up.
fn builtin_name(rid: u32) -> &'static str {
    match rid {
        544 => "Administrators",
        555 => "Remote Desktop Users",
        562 => "Distributed COM Users",
        580 => "Remote Management Users",
        _ => "",
    }
}

fn wsa_init() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        // SAFETY: plain initialisation; reference counted by Winsock.
        unsafe { WSAStartup(0x0202, &mut data) };
    });
}

impl Probe for WinProbe {
    fn reachable(&self, host: &str) -> bool {
        use std::net::ToSocketAddrs;
        let Ok(addrs) = (host, 445u16).to_socket_addrs() else { return false };
        let addrs: Vec<SocketAddr> = addrs.collect();
        addrs.iter().any(|a| TcpStream::connect_timeout(a, self.timeout).is_ok())
    }

    fn net_sessions(&self, host: &str) -> Result<Vec<RawSession>, CallError> {
        let server = unc(host);
        let mut resume = 0u32;
        enumerate::<SESSION_INFO_10, _>(
            // SAFETY: valid server name; out pointers live for the call.
            |buf, read, total| unsafe { NetSessionEnum(server.as_ptr(), null(), null(), 10, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
            |s| unsafe { RawSession { client: from_wide(s.sesi10_cname), user: from_wide(s.sesi10_username) } },
        )
    }

    fn logged_on(&self, host: &str) -> Result<Vec<RawLogon>, CallError> {
        let server = unc(host);
        let mut resume = 0u32;
        enumerate::<WKSTA_USER_INFO_1, _>(
            |buf, read, total| unsafe { NetWkstaUserEnum(server.as_ptr(), 1, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
            |w| unsafe { RawLogon { user: from_wide(w.wkui1_username), domain: from_wide(w.wkui1_logon_domain) } },
        )
    }

    fn local_group(&self, host: &str, rid: u32) -> Result<Vec<RawMember>, CallError> {
        let name = lookup_sid(Some(host), &format!("S-1-5-32-{rid}")).map(|(n, _, _)| n).unwrap_or_else(|| builtin_name(rid).into());
        let server = unc(host);
        let group = wide(&name);
        let mut resume = 0usize;
        enumerate::<LOCALGROUP_MEMBERS_INFO_2, _>(
            |buf, read, total| unsafe {
                NetLocalGroupGetMembers(server.as_ptr(), group.as_ptr(), 2, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume)
            },
            |m| unsafe {
                RawMember {
                    sid: sid_string(m.lgrmi2_sid).unwrap_or_default(),
                    sid_type: SidType::from_sid_name_use(m.lgrmi2_sidusage),
                    name: from_wide(m.lgrmi2_domainandname),
                }
            },
        )
    }

    fn account_sid(&self, account: &str) -> Option<(String, SidType)> {
        let w = wide(account);
        let (mut cb, mut cd) = (0u32, 0u32);
        let mut use_: SID_NAME_USE = 0;
        // SAFETY: first call sizes the buffers, second fills them.
        unsafe {
            LookupAccountNameW(null(), w.as_ptr(), null_mut(), &mut cb, null_mut(), &mut cd, &mut use_);
            if cb == 0 {
                return None;
            }
            let mut sid = vec![0u8; cb as usize];
            let mut dom = vec![0u16; cd.max(1) as usize];
            if LookupAccountNameW(null(), w.as_ptr(), sid.as_mut_ptr() as PSID, &mut cb, dom.as_mut_ptr(), &mut cd, &mut use_) == 0 {
                return None;
            }
            sid_string(sid.as_mut_ptr() as PSID).map(|s| (s, SidType::from_sid_name_use(use_)))
        }
    }

    fn host_of_ip(&self, ip: IpAddr) -> Option<String> {
        wsa_init();
        // sockaddr_in (16 bytes) / sockaddr_in6 (28 bytes), port 0.
        let mut raw = [0u8; 28];
        let len = match ip {
            IpAddr::V4(v4) => {
                raw[..2].copy_from_slice(&2u16.to_le_bytes());
                raw[4..8].copy_from_slice(&v4.octets());
                16
            }
            IpAddr::V6(v6) => {
                raw[..2].copy_from_slice(&23u16.to_le_bytes());
                raw[8..24].copy_from_slice(&v6.octets());
                28
            }
        };
        let mut host = vec![0u16; NI_MAXHOST as usize];
        // SAFETY: `raw` holds a complete socket address of `len` bytes.
        let rc = unsafe { GetNameInfoW(raw.as_ptr() as *const SOCKADDR, len, host.as_mut_ptr(), NI_MAXHOST, null_mut(), 0, NI_NAMEREQD as i32) };
        (rc == 0).then(|| unsafe { from_wide(host.as_ptr()) }).filter(|h| !h.is_empty())
    }
}

#[cfg(test)]
mod tests {
    //! Read-only calls against this machine.
    use super::*;

    fn me() -> String {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into())
    }

    #[test]
    fn local_administrators_on_this_machine() {
        let p = WinProbe::default();
        let members = p.local_group(&me(), 544).expect("Administrators is readable locally");
        assert!(!members.is_empty(), "Administrators always has a member");
        for m in &members {
            assert!(m.sid.starts_with("S-1-5-"), "{m:?}");
            assert!(m.name.contains('\\'), "DOMAIN\\name: {m:?}");
        }
        // The built-in Administrator (RID 500) of this machine, if present, is a local user.
        let local = crate::Target { sid: None, name: me(), domain: None }.netbios();
        if let Some(a) = members.iter().find(|m| m.sid.ends_with("-500")) {
            assert_eq!(crate::member(a, &local).unwrap().ty.as_deref(), Some("LocalUser"));
        }
    }

    #[test]
    fn localized_builtin_names_resolve() {
        let (name, dom, use_) = lookup_sid(None, "S-1-5-32-544").expect("builtin alias");
        assert!(!name.is_empty() && !dom.is_empty());
        assert_eq!(SidType::from_sid_name_use(use_), SidType::Alias);
    }

    #[test]
    fn account_lookup_round_trips() {
        let user = std::env::var("USERNAME").unwrap();
        let dom = std::env::var("USERDOMAIN").unwrap();
        let (sid, ty) = WinProbe::default().account_sid(&format!("{dom}\\{user}")).expect("own account");
        assert!(sid.starts_with("S-1-5-21-"), "{sid}");
        assert_eq!(ty, SidType::User);
        let (n, _, _) = lookup_sid(None, &sid).unwrap();
        assert!(n.eq_ignore_ascii_case(&user));
    }

    #[test]
    fn workstation_users_and_sessions_answer() {
        let p = WinProbe::default();
        // Both calls may legitimately be denied to a non-admin; any other
        // failure (or a crash in the buffer handling) is a bug.
        match p.logged_on(&me()) {
            Ok(list) => assert!(list.iter().all(|l| !l.user.is_empty())),
            Err(e) => assert_eq!(e, CallError::AccessDenied),
        }
        match p.net_sessions(&me()) {
            Ok(_) | Err(CallError::AccessDenied) => {}
            Err(e) => panic!("NetSessionEnum: {e}"),
        }
    }

    #[test]
    fn closed_port_is_unreachable_and_loopback_resolves() {
        let p = WinProbe { timeout: Duration::from_millis(300) };
        assert!(!p.reachable("host.invalid"));
        let h = p.host_of_ip("127.0.0.1".parse().unwrap());
        assert!(h.is_some(), "loopback has a name");
    }
}
