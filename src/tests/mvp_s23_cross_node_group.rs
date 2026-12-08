// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
use super::*;

#[cfg(feature = "realnet")]
#[test]
fn mvp_s23_realnet_cross_node_group() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("RAMFLUX_ITEST_REALNET").as_deref() != Ok("1") {
        eprintln!("skipping realnet full test; set RAMFLUX_ITEST_REALNET=1");
        return Ok(());
    }

    let node_a = start_s22_production_node(
        "ramflux-s23-prod-node-a",
        "node_a.realnet",
        S22ProductionPorts {
            gateway: 60_143,
            federation_admin: 60_182,
            federation_public: 60183,
            federation_mesh: 60_452,
            signaling_turn_udp: 60_478,
            signaling_turn_tcp: 60_479,
        },
    )?;
    let node_b = start_s22_production_node(
        "ramflux-s23-prod-node-b",
        "node_b.realnet",
        S22ProductionPorts {
            gateway: 61_143,
            federation_admin: 61_182,
            federation_public: 61183,
            federation_mesh: 61_452,
            signaling_turn_udp: 61_478,
            signaling_turn_tcp: 61_479,
        },
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        Box::pin(mvp_s23_assert_cross_node_group(&node_a, &node_b)).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    drop(node_b);
    drop(node_a);
    Ok(())
}
