#![no_std]
#![no_main]


use aya_ebpf::helpers::bpf_probe_read_kernel;
use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{kprobe, map},
    maps::PerfEventArray,
    programs::ProbeContext,
};
use core::result::Result;
use core::mem;
use edr_common::PacketLog;

#[map]
static EVENTS: PerfEventArray<PacketLog> = PerfEventArray::new(0);

#[kprobe]
pub fn edr(ctx: ProbeContext) -> u32 {
    match try_edr(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

fn try_edr(ctx: ProbeContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // 第1引数 (struct sock *sk) を取得
    let sk_ptr: *const sock_common = ctx.arg(0).ok_or(1u32)?;

    // sock_common 構造体から IP と ポートを読み取る
    // カーネルメモリからの読み取りなので bpf_probe_read_kernel を使用
    let sk_common = unsafe { 
        bpf_probe_read_kernel(sk_ptr).map_err(|_| 1u32)? 
    };

    let mut log: PacketLog = unsafe { core::mem::zeroed() };
    log.pid = (pid_tgid >> 32) as u32;
    log.comm = comm;
    
    // sk_common から情報を抽出 (IPv4)
    log.remote_addr = sk_common.skc_daddr;
    log.remote_port = sk_common.skc_dport;

    unsafe {
        EVENTS.output(&ctx, &log, 0);
    }

    Ok(0)
}

// 必要な最小限の構造体定義を追加
#[repr(C)]
struct sock_common {
    skc_daddr: u32,      // 外向きのIPv4アドレス
    skc_rcv_saddr: u32,  // 内向きのIPv4アドレス
    skc_dport: u16,      // 宛先ポート
    skc_num: u16,        // ソースポート
    // 他のフィールドは省略
}



#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
