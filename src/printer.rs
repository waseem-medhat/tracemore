//! Console printer

use tokio::sync::mpsc::UnboundedReceiver;

use crate::tracer::Probe;

pub async fn probes(
    tracer_rx: &mut UnboundedReceiver<anyhow::Result<Probe>>,
) -> anyhow::Result<()> {
    while let Some(Ok(probe)) = tracer_rx.recv().await {
        if probe.hosts.is_empty() {
            println!("{:>2} [no response]", probe.ttl);
        }

        for (i, (ip, host)) in probe.hosts.iter().enumerate() {
            let durations_fmt = host
                .rtts
                .iter()
                .map(|d| format!("{d:.1?}"))
                .collect::<Vec<_>>()
                .join(" ");

            if i == 0 {
                print!("{:>2} ", probe.ttl);
            } else {
                print!("   ");
            }

            if let Some(hostname) = &host.name {
                println!("{hostname} ({ip}) {durations_fmt}");
            } else {
                println!("{ip} ({ip}) {durations_fmt}");
            }
        }
    }

    Ok(())
}
