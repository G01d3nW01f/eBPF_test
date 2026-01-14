#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketLog {
    pub pid: u32,
    pub comm: [u8; 16],
    pub remote_addr: u32,
    pub remote_port: u16,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PacketLog {}
