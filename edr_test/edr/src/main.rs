use aya::maps::PerfEventArray;
use aya::util::online_cpus;
use bytes::BytesMut;
use edr_common::PacketLog;
use log::info;
use tokio::signal;
use std::net::Ipv4Addr;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .init();

    // 1. Ebpf をロードする
    let mut bpf = aya::Ebpf::load(aya::include_bytes_aligned!(
        concat!(env!("OUT_DIR"), "/edr")
    ))?;

    // 2. KProbeをアタッチ
    let program: &mut aya::programs::KProbe = bpf.program_mut("edr").ok_or(anyhow::anyhow!("program not found"))?.try_into()?;
    program.load()?;
    program.attach("tcp_connect", 0)?;

    // 【重要：ライフタイム問題の解決】
    // bpf を Box に入れてから leak させることで、参照をプログラム終了まで有効 ('static) にします。
    // これにより tokio::spawn に安心して渡せるようになります。
    let bpf: &'static mut aya::Ebpf = Box::leak(Box::new(bpf));

    // 3. マップの取得 (bpfは'staticなので、perf_arrayも'staticな参照を持てる)
    let mut perf_array = PerfEventArray::try_from(bpf.map_mut("EVENTS").ok_or(anyhow::anyhow!("map not found"))?)?;

    info!("Waiting for events... Press Ctrl-C to stop.");

    for cpu_id in online_cpus().map_err(|e| anyhow::anyhow!("online_cpus failed: {:?}", e))? {
        // cpu_id ごとのバッファを開く
        let mut buf = perf_array.open(cpu_id, None)?;

        tokio::spawn(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(1024))
                .collect::<Vec<_>>();

            loop {
                match buf.read_events(&mut buffers) {
                    Ok(events) => {
                        if events.read == 0 {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        for i in 0..events.read {
                            let buf = &buffers[i];
                            let ptr = buf.as_ptr() as *const PacketLog;
                            let data = unsafe { &*ptr };

                            let comm = std::str::from_utf8(&data.comm)
                                .unwrap_or("unknown")
                                .trim_matches(char::from(0));

                            let ip = std::net::Ipv4Addr::from(data.remote_addr.to_le_bytes());
                            let port = u16::from_be(data.remote_port);
                            if port > 0 {
                            println!("ALERT: Process [{}] (PID: {}) -> {}:{}", comm, data.pid,ip,port);
                            }
                        }
                    }
                    Err(_) => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                }
            }
        });
    }

    signal::ctrl_c().await?;
    info!("Exiting...");

    Ok(())
}
