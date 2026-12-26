//! macOS raw Ethernet via `PF_NDRV` (Network Driver Raw), the Darwin protocol
//! family for unregistered EtherTypes such as NDN's 0x8624.
//!
//! PF_NDRV delivers full Ethernet frames (no SOCK_DGRAM header stripping), so
//! the source MAC is read from bytes [6..12] and TX must prepend
//! `[dst][src][0x86 0x24]` — the `send_to`/`send_to_mcast` helpers do that.
//! The NDN multicast group `01:00:5e:00:17:aa` is joined via
//! `NDRV_ADDMULTICAST` after bind. Requires root.

#![cfg(target_os = "macos")]

use std::ffi::CStr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

use bytes::Bytes;
use tokio::io::unix::AsyncFd;

use ndn_transport::MacAddr;

use crate::NDN_ETHERTYPE;

const PF_NDRV: libc::c_int = 27;
const SOL_NDRVPROTO: libc::c_int = 27;
const NDRV_SETDMXSPEC: libc::c_int = 1;
const NDRV_ADDMULTICAST: libc::c_int = 3;
const NDRV_DEMUXTYPE_ETHERTYPE: u16 = 3;
const NDRV_PROTOCOL_DESC_VERS: u32 = 1;
const IFNAMSIZ: usize = 16;

#[repr(C)]
struct SockaddrNdrv {
    snd_len: u8,
    snd_family: u8,
    snd_name: [u8; IFNAMSIZ],
}

impl SockaddrNdrv {
    fn new(iface: &str) -> Self {
        let mut snd_name = [0u8; IFNAMSIZ];
        let bytes = iface.as_bytes();
        let len = bytes.len().min(IFNAMSIZ - 1);
        snd_name[..len].copy_from_slice(&bytes[..len]);
        Self {
            snd_len: std::mem::size_of::<Self>() as u8,
            snd_family: PF_NDRV as u8,
            snd_name,
        }
    }
}

#[repr(C)]
struct NdrvDemuxDesc {
    desc_type: u16,
    desc_len: u16,
    /// EtherType in network byte order, zero-padded to 4 bytes.
    ether_type: [u8; 4],
}

#[repr(C)]
struct NdrvProtocolDesc {
    version: u32,
    protocol_family: u32,
    demux_count: u32,
    _pad: u32,
    demux_list: *const NdrvDemuxDesc,
}

/// Simplified `sockaddr_dl` (just enough for the multicast-join MAC).
#[repr(C)]
struct SockaddrDl {
    sdl_len: u8,
    sdl_family: u8,
    sdl_index: u16,
    sdl_type: u8,
    sdl_nlen: u8,
    sdl_alen: u8,
    sdl_slen: u8,
    sdl_data: [u8; 12],
}

impl SockaddrDl {
    fn for_mac(mac: &MacAddr) -> Self {
        let mut sdl_data = [0u8; 12];
        sdl_data[..6].copy_from_slice(mac.as_bytes());
        Self {
            sdl_len: std::mem::size_of::<Self>() as u8,
            sdl_family: 18, // AF_LINK
            sdl_index: 0,
            sdl_type: 0,
            sdl_nlen: 0,
            sdl_alen: 6,
            sdl_slen: 0,
            sdl_data,
        }
    }
}

pub const NDN_ETHER_MCAST_MAC: MacAddr = MacAddr([0x01, 0x00, 0x5E, 0x00, 0x17, 0xAA]);
/// dst(6) + src(6) + EtherType(2).
const ETHER_HEADER_LEN: usize = 14;

pub fn get_iface_mac(iface: &str) -> std::io::Result<MacAddr> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let target = iface.as_bytes();
        let mut result: Option<MacAddr> = None;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let name = CStr::from_ptr(ifa.ifa_name);
            if name.to_bytes() == target && !ifa.ifa_addr.is_null() {
                let sa = &*ifa.ifa_addr;
                if sa.sa_family as i32 == libc::AF_LINK {
                    let sdl = &*(ifa.ifa_addr as *const SockaddrDl);
                    let nlen = sdl.sdl_nlen as usize;
                    let alen = sdl.sdl_alen as usize;
                    if alen >= 6 && nlen + 6 <= sdl.sdl_data.len() {
                        let mac_bytes: [u8; 6] = sdl.sdl_data[nlen..nlen + 6].try_into().unwrap();
                        result = Some(MacAddr::new(mac_bytes));
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);

        result.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no MAC address found for interface {iface}"),
            )
        })
    }
}

/// Async PF_NDRV socket bound to an Ethernet interface. Receives/sends full
/// raw frames for EtherType 0x8624.
pub struct NdrvSocket {
    socket: AsyncFd<OwnedFd>,
    iface: String,
    local_mac: MacAddr,
    sa: SockaddrNdrv,
}

impl NdrvSocket {
    /// Opens a PF_NDRV socket, registers EtherType 0x8624, and joins the NDN
    /// multicast group. Requires root.
    pub fn new(iface: impl Into<String>) -> std::io::Result<Self> {
        let iface = iface.into();
        let local_mac = get_iface_mac(&iface)?;

        let fd = unsafe { libc::socket(PF_NDRV, libc::SOCK_RAW, 0) };
        if fd == -1 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let sa = SockaddrNdrv::new(&iface);
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sa as *const SockaddrNdrv as *const libc::sockaddr,
                std::mem::size_of::<SockaddrNdrv>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let ethertype_be = NDN_ETHERTYPE.to_be_bytes();
        let demux = NdrvDemuxDesc {
            desc_type: NDRV_DEMUXTYPE_ETHERTYPE,
            desc_len: 2,
            ether_type: [ethertype_be[0], ethertype_be[1], 0, 0],
        };
        let proto_desc = NdrvProtocolDesc {
            version: NDRV_PROTOCOL_DESC_VERS,
            protocol_family: NDN_ETHERTYPE as u32,
            demux_count: 1,
            _pad: 0,
            demux_list: &demux as *const NdrvDemuxDesc,
        };
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NDRVPROTO,
                NDRV_SETDMXSPEC,
                &proto_desc as *const NdrvProtocolDesc as *const libc::c_void,
                std::mem::size_of::<NdrvProtocolDesc>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mcast_sdl = SockaddrDl::for_mac(&NDN_ETHER_MCAST_MAC);
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NDRVPROTO,
                NDRV_ADDMULTICAST,
                &mcast_sdl as *const SockaddrDl as *const libc::c_void,
                std::mem::size_of::<SockaddrDl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };

        // SAFETY: the `AsyncFd` owns the open descriptor, and nothing replaces or closes it
        // before the `AsyncFd` is dropped.
        let socket = unsafe { AsyncFd::register(fd)? };
        Ok(Self {
            socket,
            iface,
            local_mac,
            sa,
        })
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn local_mac(&self) -> MacAddr {
        self.local_mac
    }

    /// Returns `(payload, source_mac)` with the 14-byte Ethernet header
    /// stripped; source MAC is read from frame bytes [6..12].
    pub async fn recv(&self) -> std::io::Result<(Bytes, MacAddr)> {
        let mut buf = vec![0u8; 1514 + ETHER_HEADER_LEN];
        loop {
            let mut guard = self.socket.readable().await?;
            match guard.try_io(|fd| {
                let n = unsafe {
                    libc::recv(
                        fd.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n == -1 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) if n >= ETHER_HEADER_LEN => {
                    let src_mac = MacAddr([buf[6], buf[7], buf[8], buf[9], buf[10], buf[11]]);
                    let payload = Bytes::copy_from_slice(&buf[ETHER_HEADER_LEN..n]);
                    return Ok((payload, src_mac));
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Prepends `[dst_mac][local_mac][0x86 0x24]` and sends the frame.
    pub async fn send_to(&self, payload: &[u8], dst_mac: &MacAddr) -> std::io::Result<()> {
        let mut frame = Vec::with_capacity(ETHER_HEADER_LEN + payload.len());
        frame.extend_from_slice(dst_mac.as_bytes());
        frame.extend_from_slice(self.local_mac.as_bytes());
        let et = NDN_ETHERTYPE.to_be_bytes();
        frame.extend_from_slice(&et);
        frame.extend_from_slice(payload);

        loop {
            let mut guard = self.socket.writable().await?;
            match guard.try_io(|fd| {
                let n = unsafe {
                    libc::sendto(
                        fd.as_raw_fd(),
                        frame.as_ptr() as *const libc::c_void,
                        frame.len(),
                        0,
                        &self.sa as *const SockaddrNdrv as *const libc::sockaddr,
                        std::mem::size_of::<SockaddrNdrv>() as libc::socklen_t,
                    )
                };
                if n == -1 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn send_to_mcast(&self, payload: &[u8]) -> std::io::Result<()> {
        self.send_to(payload, &NDN_ETHER_MCAST_MAC).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndrv_mcast_mac_is_multicast() {
        assert_eq!(NDN_ETHER_MCAST_MAC.as_bytes()[0] & 0x01, 0x01);
    }

    #[test]
    fn sockaddr_ndrv_name_encoding() {
        let sa = SockaddrNdrv::new("en0");
        assert_eq!(sa.snd_family, PF_NDRV as u8);
        assert_eq!(&sa.snd_name[..3], b"en0");
        assert_eq!(sa.snd_name[3], 0);
    }

    #[test]
    fn new_without_root_fails_with_eperm() {
        match NdrvSocket::new("en0") {
            Err(e) => {
                let raw = e.raw_os_error().unwrap_or(0);
                assert!(
                    raw == libc::EPERM || raw == libc::EACCES || raw == libc::ENOENT,
                    "expected permission error, got: {e}"
                );
            }
            Ok(_) => {}
        }
    }
}
