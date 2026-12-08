// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
use super::*;
#[cfg(feature = "realnet")]
#[path = "s35_fixture.rs"]
mod fixture;
#[cfg(feature = "realnet")]
#[path = "s35_owncopy.rs"]
mod owncopy;

#[cfg(feature = "realnet")]
#[test]
fn mvp_s35_realnet_multi_device_activation_fanout() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("RAMFLUX_ITEST_REALNET").as_deref() != Ok("1") {
        eprintln!("skipping realnet full test; set RAMFLUX_ITEST_REALNET=1");
        return Ok(());
    }

    if std::env::var("RAMFLUX_S35_CLIENT_ENV_READY").as_deref() == Ok("1") {
        return fixture::run_client();
    }

    let ports = S8ComposePorts {
        gateway_http: 63_351,
        gateway_quic: 63_361,
        router_http: 63_350,
        router_mesh: 63_362,
        notify_http: 63_353,
        federation_http: 63_352,
        federation_mesh: 63_363,
        relay_http: 63_354,
        relay_media_udp: 63_355,
        signaling_turn_udp: 63_356,
        signaling_turn_tcp: 63_359,
        retention_http: 63_357,
    };
    // The v3 overlay requires signed provider material even though this slice sends no objects.
    // Reuse the shared material owner so compose teardown precedes removal of its bind mounts.
    let mut stack = start_client_directory_stack_with_issuer(
        "ramflux-s35-multi-device",
        ports,
        &[
            ("RAMFLUX_ITEST_GATEWAY_B_HTTP_PORT".to_owned(), "63358".to_owned()),
            ("RAMFLUX_ITEST_GATEWAY_B_QUIC_PORT".to_owned(), "63364".to_owned()),
            ("RAMFLUX_ITEST_GATEWAY_B_TCP_PORT".to_owned(), "63364".to_owned()),
            ("RAMFLUX_ITEST_RELAY_CLIENT_QUIC_PORT".to_owned(), "63365".to_owned()),
            (
                COMPOSE_FAILURE_LOG_SERVICES_ENV.to_owned(),
                "ramflux-relay,ramflux-gateway,ramflux-gateway-b,ramflux-notify".to_owned(),
            ),
        ],
        fixture::OWNER_HOME_NODE,
        fixture::OWNER_GATEWAY,
    )?;
    let node = &stack.node;
    wait_for_itest_service(&format!("http://127.0.0.1:{}", ports.notify_http), "notify")?;
    wait_for_itest_service(&format!("http://127.0.0.1:{}", ports.relay_http), "relay")?;
    wait_for_itest_service(&format!("http://127.0.0.1:{}", ports.retention_http), "retention")?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        if std::env::var("RAMFLUX_OBJECT_V3").is_ok_and(|value| {
            matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
        }) {
            wait_relay_quic_healthy("127.0.0.1:63365", "ramflux-relay", &node.ca_cert).await?;
        }
        wait_for_private_gateway_quic(node.gateway_quic_addr, &node.ca_cert).await?;
        let status = fixture::child_command(
            &std::env::current_exe()?,
            node.gateway_quic_addr,
            &node.ca_cert,
            &format!("http://127.0.0.1:{}", ports.relay_http),
        )
        .status()
        .await?;
        assert!(status.success(), "s35 configured client child failed: {status}");
        assert_native_replacement_lifecycle(node, "127.0.0.1:63365", "s35_native_replacement")
            .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    stack.node.guard.mark_success();
    Ok(())
}

#[cfg(all(test, feature = "realnet"))]
#[allow(clippy::too_many_lines)]
async fn mvp_s35_assert_multi_device_activation(
    gateway_quic_addr: std::net::SocketAddr,
    ca_cert: &Path,
    relay_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_mins(4);
    let temp_root = temp_root("s35_multi_device")?;
    let bob_primary_socket = temp_root.join("bob_a/rfd.sock");
    let bob_restored_socket = temp_root.join("bob_b/rfd.sock");
    let alice_socket = temp_root.join("alice/rfd.sock");
    let backup_path = temp_root.join("bob-root-backup.ramflux.json");
    let (bob_primary_tx, bob_primary_rx) = tokio::sync::watch::channel(false);
    let (bob_restored_tx, bob_restored_rx) = tokio::sync::watch::channel(false);
    let (alice_tx, alice_rx) = tokio::sync::watch::channel(false);
    let bob_primary_server = ramflux_sdk::serve_local_bus_until(
        crate::harness::legacy_accounts::config(&bob_primary_socket, temp_root.join("bob_a/data")),
        bob_primary_rx,
    );
    let bob_restored_server = ramflux_sdk::serve_local_bus_until(
        crate::harness::legacy_accounts::config(&bob_restored_socket, temp_root.join("bob_b/data")),
        bob_restored_rx,
    );
    let alice_server = ramflux_sdk::serve_local_bus_until(
        crate::harness::legacy_accounts::config(&alice_socket, temp_root.join("alice/data")),
        alice_rx,
    );

    let flow = async {
        let result = async {
            mvp_s4_wait_for_socket(&bob_primary_socket).await?;
            mvp_s4_wait_for_socket(&bob_restored_socket).await?;
            mvp_s4_wait_for_socket(&alice_socket).await?;
            let mut bob_primary = ramflux_sdk::LocalBusClient::connect(&bob_primary_socket).await?;
            let mut bob_restored =
                ramflux_sdk::LocalBusClient::connect(&bob_restored_socket).await?;
            let mut alice = ramflux_sdk::LocalBusClient::connect(&alice_socket).await?;

            let bob_commitment = mvp_s35_create_account(
                &mut bob_primary,
                gateway_quic_addr,
                ca_cert,
                MvpS35AccountSpec {
                    local_account_id: "bob_s35_account",
                    principal_id: "principal_s35_bob",
                    device_id: "bob_device_s35_a",
                    target_delivery_id: "target_s35_bob_a",
                    root_seed: [0x35; 32],
                    device_seed: [0x36; 32],
                },
            )
            .await?;
            let alice_commitment = mvp_s35_create_account(
                &mut alice,
                gateway_quic_addr,
                ca_cert,
                MvpS35AccountSpec {
                    local_account_id: "alice_s35_account",
                    principal_id: "principal_s35_alice",
                    device_id: "alice_device_s35",
                    target_delivery_id: "target_s35_alice",
                    root_seed: [0x45; 32],
                    device_seed: [0x46; 32],
                },
            )
            .await?;

            bob_primary
                .request(
                    Some("bob_s35_account".to_owned()),
                    "account",
                    "account.backup.export",
                    serde_json::to_value(ramflux_sdk::LocalBusAccountBackupExportRequest {
                        output_path: backup_path.display().to_string(),
                        passphrase: "s35-backup-passphrase-strong".to_owned(),
                    })?,
                )
                .await?;
            bob_restored
                .request(
                    None,
                    "account",
                    "account.backup.import",
                    serde_json::to_value(ramflux_sdk::LocalBusAccountBackupImportRequest {
                        input_path: backup_path.display().to_string(),
                        passphrase: "s35-backup-passphrase-strong".to_owned(),
                    })?,
                )
                .await?;
            let activated: ramflux_sdk::LocalBusDeviceActivateResponse = serde_json::from_value(
                bob_restored
                    .request(
                        Some("bob_s35_account".to_owned()),
                        "device",
                        "device.activate",
                        serde_json::to_value(ramflux_sdk::LocalBusDeviceActivateRequest {
                            node_id: None,
                            device_id: "bob_device_s35_b".to_owned(),
                            target_delivery_id: "target_s35_bob_b".to_owned(),
                            device_seed: [0x37; 32],
                            device_epoch: Some(1),
                        })?,
                    )
                    .await?,
            )?;
            assert_eq!(activated.device_id, "bob_device_s35_b");
            assert_eq!(activated.devices.len(), 2);

            let listed: ramflux_sdk::LocalBusDeviceListResponse = serde_json::from_value(
                bob_restored
                    .request(
                        Some("bob_s35_account".to_owned()),
                        "device",
                        "device.list",
                        serde_json::json!({}),
                    )
                    .await?,
            )?;
            assert_eq!(listed.principal_id, "principal_s35_bob");
            assert!(
                listed
                    .devices
                    .iter()
                    .any(|device| { device.device_id == "bob_device_s35_a" && !device.is_local })
            );
            assert!(
                listed
                    .devices
                    .iter()
                    .any(|device| { device.device_id == "bob_device_s35_b" && device.is_local })
            );

            mvp_s35_add_contact(
                &mut bob_restored,
                "bob_s35_account",
                &bob_commitment,
                &alice_commitment,
            )
            .await?;
            mvp_s35_add_contact(
                &mut alice,
                "alice_s35_account",
                &alice_commitment,
                &bob_commitment,
            )
            .await?;
            let safety = bob_restored
                .request(
                    Some("bob_s35_account".to_owned()),
                    "contact",
                    "contact.safety_number",
                    serde_json::to_value(ramflux_sdk::LocalBusContactSafetyRequest {
                        contact_identity_commitment: alice_commitment.clone(),
                    })?,
                )
                .await?;
            assert_eq!(safety["self_device_count"], 2);

            let submitted = alice
                .request(
                    Some("alice_s35_account".to_owned()),
                    "message",
                    "message.submit",
                    serde_json::to_value(ramflux_sdk::LocalBusMessageSubmitRequest {
                        conversation_id: "conv_s35_alice_bob".to_owned(),
                        message_id: "msg_s35_alice_to_bob".to_owned(),
                        envelope_id: "env_s35_alice_to_bob".to_owned(),
                        source_principal_id: "principal_s35_alice".to_owned(),
                        sender_id: "alice_s35".to_owned(),
                        recipient_device_id: Some("bob_device_s35_a".to_owned()),
                        recipient_principal_commitment: Some(bob_commitment.clone()),
                        target_delivery_id: "target_s35_bob_a".to_owned(),
                        encrypted_body_base64: String::new(),
                        plaintext_body_base64: Some(ramflux_protocol::encode_base64url(
                            b"s35 hello both devices",
                        )),
                        created_at: itest_now_unix_seconds(),
                        ttl: 300,
                        attachments: Vec::new(),
                        federation: None,
                    })?,
                )
                .await?;
            assert_eq!(submitted["envelope"]["envelope_id"], "env_s35_alice_to_bob");
            let bob_primary_received = bob_primary
                .request(
                    Some("bob_s35_account".to_owned()),
                    "message",
                    "message.receive",
                    serde_json::to_value(ramflux_sdk::LocalBusMessageReceiveRequest {
                        limit: 10,
                        conversation_id: Some("conv_s35_alice_bob".to_owned()),
                        auto_fetch_attachments: false,
                        relay_service_key_base64: None,
                    })?,
                )
                .await?;
            assert_s35_decrypted_body(&bob_primary_received, b"s35 hello both devices")?;

            owncopy::assert_live_sent_messages(
                &mut bob_primary,
                &mut bob_restored,
                &alice_commitment,
                &bob_commitment,
                &bob_restored_socket,
            )
            .await?;

            mvp_s35_assert_encrypted_own_device_sync(
                &mut bob_primary,
                &mut bob_restored,
                &bob_commitment,
            )
            .await?;

            owncopy::assert_history_keeps_one_row(
                &mut bob_primary,
                &mut bob_restored,
                relay_endpoint,
            )
            .await?;

            drop(bob_primary);
            drop(bob_restored);
            drop(alice);
            Ok::<(), Box<dyn std::error::Error>>(())
        }
        .await;
        let _ = bob_primary_tx.send(true);
        let _ = bob_restored_tx.send(true);
        let _ = alice_tx.send(true);
        result
    };
    let (bob_primary_result, bob_restored_result, alice_result, flow_result) =
        Box::pin(tokio::time::timeout_at(deadline, async {
            tokio::join!(bob_primary_server, bob_restored_server, alice_server, flow)
        }))
        .await
        .map_err(|_elapsed| "S35 multi-device flow timed out")?;
    bob_primary_result?;
    bob_restored_result?;
    alice_result?;
    flow_result?;
    // Stop the account drivers before their device sessions are reused by the raw frame checks.
    tokio::time::timeout_at(
        deadline,
        mvp_s35_assert_second_device_deliver_frame_transport(gateway_quic_addr, ca_cert),
    )
    .await
    .map_err(|_| "S35 frame transport phase timed out")??;
    std::fs::remove_dir_all(&temp_root)?;
    Ok(())
}

#[cfg(all(test, feature = "realnet"))]
struct MvpS35GatewayFrameSession {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    open: ramflux_node_core::GatewayOpenFrame,
    session: ramflux_node_core::GatewaySessionEstablishedFrame,
    root_commitment: String,
    device_seed: [u8; 32],
}

#[cfg(all(test, feature = "realnet"))]
struct MvpS35FrameDevice<'a> {
    root_seed: [u8; 32],
    principal_id: &'a str,
    device_id: &'a str,
    target_delivery_id: &'a str,
    device_seed: [u8; 32],
    device_epoch: u64,
    nonce_suffix: &'a str,
}

#[cfg(all(test, feature = "realnet"))]
#[allow(clippy::too_many_lines)]
async fn mvp_s35_assert_second_device_deliver_frame_transport(
    gateway_quic_addr: std::net::SocketAddr,
    ca_cert: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut bob_b = mvp_s35_open_registered_gateway_frame_session(
        gateway_quic_addr,
        ca_cert,
        MvpS35FrameDevice {
            root_seed: [0x35; 32],
            principal_id: "principal_s35_bob",
            device_id: "bob_device_s35_b",
            target_delivery_id: "target_s35_bob_b",
            device_seed: [0x37; 32],
            device_epoch: 1,
            nonce_suffix: "bob_b_deliver",
        },
    )
    .await?;
    assert_ne!(bob_b.session.resume_token, "");
    let previous_bob_b_cursor =
        bob_b.session.accepted_cursor.as_ref().map_or(0, |cursor| cursor.inbox_seq);

    let mut alice = mvp_s35_open_registered_gateway_frame_session(
        gateway_quic_addr,
        ca_cert,
        MvpS35FrameDevice {
            root_seed: [0x45; 32],
            principal_id: "principal_s35_alice",
            device_id: "alice_device_s35",
            target_delivery_id: "target_s35_alice",
            device_seed: [0x46; 32],
            device_epoch: 1,
            nonce_suffix: "alice_submit_to_bob_b",
        },
    )
    .await?;

    let mut envelope = itest_envelope("env_s35_frame_alice_to_bob_b", "target_s35_bob_b");
    envelope.source_principal_id = "principal_s35_alice".to_owned();
    envelope.source_device_id = "alice_device_s35".to_owned();
    envelope.encrypted_payload =
        ramflux_protocol::encode_base64url(b"s35 direct frame payload for bob b");
    envelope.payload_hash = ramflux_crypto::blake3_256_base64url(
        "ramflux.test.s35.second_device_frame.v1",
        envelope.encrypted_payload.as_bytes(),
    );
    let submit =
        mvp_s35_submit_frame(&alice.open, envelope, &alice.root_commitment, alice.device_seed)?;
    let envelope = submit.envelope.clone();
    mvp_s1_write_client_frame(
        &mut alice.send,
        &ramflux_node_core::GatewayClientFrame::Submit { submit },
    )
    .await?;

    let sender_echo = mvp_s1_expect_deliver(&mut alice.recv).await?;
    assert_eq!(sender_echo.envelope.envelope_id, "env_s35_frame_alice_to_bob_b");
    assert_eq!(sender_echo.target_delivery_id, "target_s35_bob_b");

    let delivered = mvp_s1_expect_deliver(&mut bob_b.recv).await?;
    assert_eq!(delivered.envelope.envelope_id, "env_s35_frame_alice_to_bob_b");
    assert_eq!(delivered.target_delivery_id, "target_s35_bob_b");
    assert_eq!(delivered.envelope.encrypted_payload, envelope.encrypted_payload);
    assert!(
        delivered.inbox_seq > previous_bob_b_cursor,
        "Bob B direct frame delivery did not advance beyond cursor {previous_bob_b_cursor}: {delivered:?}"
    );

    mvp_s1_write_client_frame(
        &mut bob_b.send,
        &ramflux_node_core::GatewayClientFrame::Ack {
            ack: itest_ack("env_s35_frame_alice_to_bob_b"),
        },
    )
    .await?;
    let ack_cursor = mvp_s1_expect_ack(&mut bob_b.recv).await?;
    assert_eq!(ack_cursor.target_delivery_id, "target_s35_bob_b");
    assert_eq!(ack_cursor.inbox_seq, delivered.inbox_seq);
    assert_eq!(ack_cursor.last_envelope_id.as_deref(), Some("env_s35_frame_alice_to_bob_b"));
    assert!(ack_cursor.acked_envelope_ids.contains(&"env_s35_frame_alice_to_bob_b".to_owned()));
    let cursor_frame =
        mvp_s1_expect_cursor(&mut bob_b.recv).await?.ok_or("missing S35 Bob B ack cursor")?;
    assert_eq!(cursor_frame, ack_cursor);

    let mut bob_a = mvp_s35_open_registered_gateway_frame_session(
        gateway_quic_addr,
        ca_cert,
        MvpS35FrameDevice {
            root_seed: [0x35; 32],
            principal_id: "principal_s35_bob",
            device_id: "bob_device_s35_a",
            target_delivery_id: "target_s35_bob_a",
            device_seed: [0x36; 32],
            device_epoch: 1,
            nonce_suffix: "bob_a_fanout",
        },
    )
    .await?;
    let mut fanout_envelope =
        itest_envelope("env_s35_frame_own_device_fanout", "fanout-placeholder");
    fanout_envelope.source_principal_id = "principal_s35_bob".to_owned();
    fanout_envelope.source_device_id = "bob_device_s35_a".to_owned();
    fanout_envelope.delivery_class = ramflux_protocol::DeliveryClass::SelfDeviceControl;
    fanout_envelope.encrypted_payload =
        ramflux_protocol::encode_base64url(b"s35 true own-device fanout payload");
    fanout_envelope.payload_hash = ramflux_crypto::blake3_256_base64url(
        "ramflux.test.s35.own_device_frame_fanout.v1",
        fanout_envelope.encrypted_payload.as_bytes(),
    );
    mvp_s35_bind_source(&mut fanout_envelope, &bob_a.root_commitment, bob_a.device_seed)?;
    let fanout = mvp_s35_own_device_fanout_frame(
        &bob_a.open,
        "principal_s35_bob",
        "bob_device_s35_a",
        fanout_envelope.clone(),
        [0x36; 32],
    )?;
    mvp_s1_write_client_frame(
        &mut bob_a.send,
        &ramflux_node_core::GatewayClientFrame::OwnDeviceFanout { fanout },
    )
    .await?;
    let fanout_delivered = mvp_s1_expect_deliver(&mut bob_b.recv).await?;
    let expected_fanout_envelope_id = ramflux_node_core::mvp10_fanout_envelope_id(
        "env_s35_frame_own_device_fanout",
        "bob_device_s35_b",
    );
    assert_eq!(fanout_delivered.envelope.envelope_id, expected_fanout_envelope_id);
    assert_eq!(fanout_delivered.target_delivery_id, "target_s35_bob_b");
    assert_eq!(fanout_delivered.envelope.encrypted_payload, fanout_envelope.encrypted_payload);
    assert!(
        fanout_delivered.inbox_seq > ack_cursor.inbox_seq,
        "Bob B own-device fanout delivery did not advance beyond cursor {}: {fanout_delivered:?}",
        ack_cursor.inbox_seq,
    );
    let fanout_response = mvp_s35_expect_own_device_fanout_response(&mut bob_a.recv).await?;
    assert_eq!(fanout_response.principal_id, "principal_s35_bob");
    assert_eq!(fanout_response.source_device_id, "bob_device_s35_a");
    assert_eq!(fanout_response.delivered.len(), 1);
    assert_eq!(fanout_response.delivered[0].device_id, "bob_device_s35_b");
    assert_eq!(fanout_response.delivered[0].target_delivery_id, "target_s35_bob_b");
    assert_eq!(fanout_response.delivered[0].outcome, "online");
    assert_eq!(fanout_response.delivered[0].inbox_seq, Some(fanout_delivered.inbox_seq));

    mvp_s1_write_client_frame(
        &mut bob_b.send,
        &ramflux_node_core::GatewayClientFrame::Ack {
            ack: itest_ack(&expected_fanout_envelope_id),
        },
    )
    .await?;
    let fanout_ack_cursor = mvp_s1_expect_ack(&mut bob_b.recv).await?;
    assert_eq!(fanout_ack_cursor.target_delivery_id, "target_s35_bob_b");
    assert_eq!(fanout_ack_cursor.inbox_seq, fanout_delivered.inbox_seq);
    assert_eq!(
        fanout_ack_cursor.last_envelope_id.as_deref(),
        Some(expected_fanout_envelope_id.as_str())
    );
    assert!(fanout_ack_cursor.acked_envelope_ids.contains(&expected_fanout_envelope_id));
    let fanout_cursor_frame = mvp_s1_expect_cursor(&mut bob_b.recv)
        .await?
        .ok_or("missing S35 Bob B fanout ack cursor")?;
    assert_eq!(fanout_cursor_frame, fanout_ack_cursor);

    alice.connection.close(0_u32.into(), b"s35-alice-frame-done");
    bob_a.connection.close(0_u32.into(), b"s35-bob-a-frame-done");
    bob_b.connection.close(0_u32.into(), b"s35-bob-b-frame-done");
    Ok(())
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_open_registered_gateway_frame_session(
    gateway_quic_addr: std::net::SocketAddr,
    ca_cert: &Path,
    device: MvpS35FrameDevice<'_>,
) -> Result<MvpS35GatewayFrameSession, Box<dyn std::error::Error>> {
    let (endpoint, connection, mut send, mut recv) =
        mvp_s1_open_quic_stream(gateway_quic_addr, ca_cert).await?;
    let mut open = mvp_s1_open_frame(None, 1_760_000_035, device.nonce_suffix);
    open.client_instance_id = format!("rf_s35_{}", device.device_id);
    open.device_id = device.device_id.to_owned();
    open.target_delivery_id = device.target_delivery_id.to_owned();
    open.stream_nonce = format!("nonce_s35_{}", device.nonce_suffix);
    open.source_ip_hash = Some("mvp_s35_source".to_owned());
    let root = ramflux_crypto::create_identity_root(device.principal_id, device.root_seed);
    let root_commitment =
        ramflux_crypto::identity_root_commitment(&root.signing_key.verifying_key());
    let auth = mvp_s35_rooted_auth(
        &open,
        device.principal_id,
        device.device_epoch,
        device.device_seed,
        &root_commitment,
    )?;
    mvp_s1_write_client_frame(
        &mut send,
        &ramflux_node_core::GatewayClientFrame::Open { open: open.clone() },
    )
    .await?;
    mvp_s1_write_client_frame(&mut send, &ramflux_node_core::GatewayClientFrame::Auth { auth })
        .await?;
    let session = mvp_s1_expect_session_established(&mut recv).await?;
    Ok(MvpS35GatewayFrameSession {
        _endpoint: endpoint,
        connection,
        send,
        recv,
        open,
        session,
        root_commitment,
        device_seed: device.device_seed,
    })
}

#[cfg(all(test, feature = "realnet"))]
fn mvp_s35_own_device_fanout_frame(
    open: &ramflux_node_core::GatewayOpenFrame,
    principal_id: &str,
    source_device_id: &str,
    envelope: ramflux_protocol::Envelope,
    device_seed: [u8; 32],
) -> Result<ramflux_node_core::GatewayOwnDeviceFanoutFrame, Box<dyn std::error::Error>> {
    let now = itest_now_unix_seconds();
    let signed_body = serde_json::json!({
        "principal_id": principal_id,
        "source_device_id": source_device_id,
        "envelope": &envelope,
    });
    let mut signed_request = ramflux_protocol::SignedRequest {
        schema: "ramflux.signed_request.v1".to_owned(),
        version: 1,
        domain: "ramflux.signed_request.v1".to_owned(),
        ext: ramflux_protocol::Ext::default(),
        signed: ramflux_protocol::SignedFields {
            signing_key_id: format!("device:{}", open.device_id),
            signature_alg: ramflux_protocol::SignatureAlg::Ed25519,
            signature: String::new(),
        },
        source_device_id: open.device_id.clone(),
        request_id: format!("req_fanout_{}", envelope.envelope_id),
        method: ramflux_protocol::HttpMethod::POST,
        path: "/gateway/session/own-device-fanout".to_owned(),
        device_proof_hash: "already_authed".to_owned(),
        body_hash: ramflux_crypto::blake3_256_base64url(
            ramflux_protocol::domain::ENVELOPE,
            &ramflux_protocol::canonical_json_bytes(&signed_body)?,
        ),
        nonce: format!("{}:fanout:{}", open.stream_nonce, envelope.envelope_id),
        created_at: now,
        expires_at: now.saturating_add(i64::from(ITEST_REPLAY_TTL_SECONDS)),
    };
    signed_request.signed.signature =
        ramflux_crypto::sign_protocol_object_with_seed(&signed_request, device_seed)?;
    Ok(ramflux_node_core::GatewayOwnDeviceFanoutFrame {
        signed_request,
        principal_id: principal_id.to_owned(),
        source_device_id: source_device_id.to_owned(),
        envelope,
    })
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_expect_own_device_fanout_response(
    recv: &mut quinn::RecvStream,
) -> Result<ramflux_node_core::GatewayOwnDeviceFanoutResponse, Box<dyn std::error::Error>> {
    loop {
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            ramflux_transport::read_quic_json_frame::<ramflux_node_core::GatewayServerFrame>(recv),
        )
        .await
        .map_err(|_| "timed out waiting for S35 own-device fanout response")??
        {
            ramflux_node_core::GatewayServerFrame::OwnDeviceFanout { response } => {
                return Ok(response);
            }
            ramflux_node_core::GatewayServerFrame::InBandWake { .. } => {}
            other => {
                return Err(format!("expected own-device fanout response, got {other:?}").into());
            }
        }
    }
}

#[cfg(all(test, feature = "realnet"))]
struct MvpS35AccountSpec<'a> {
    local_account_id: &'a str,
    principal_id: &'a str,
    device_id: &'a str,
    target_delivery_id: &'a str,
    root_seed: [u8; 32],
    device_seed: [u8; 32],
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_create_account(
    bus: &mut ramflux_sdk::LocalBusClient,
    gateway_quic_addr: std::net::SocketAddr,
    ca_cert: &Path,
    spec: MvpS35AccountSpec<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let request = ramflux_sdk::LocalBusAccountCreateRequest {
        label: None,
        kind: None,
        node_id: None,
        local_account_id: spec.local_account_id.to_owned(),
        principal_id: spec.principal_id.to_owned(),
        principal_commitment: String::new(),
        device_id: spec.device_id.to_owned(),
        target_delivery_id: spec.target_delivery_id.to_owned(),
        account_secret: "s35-bus-secret".to_owned(),
        root_seed: spec.root_seed,
        device_seed: spec.device_seed,
        client_mode: ramflux_sdk::LocalBusClientMode::AttendedCli,
        gateway: ramflux_sdk::GatewayQuicEndpointConfig {
            bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            gateway_addr: gateway_quic_addr,
            server_name: "localhost".to_owned(),
            ca_cert: ca_cert.to_path_buf(),
            principal_id: spec.principal_id.to_owned(),
            device_id: spec.device_id.to_owned(),
            target_delivery_id: spec.target_delivery_id.to_owned(),
            prekey_http_url: None,
        },
    };
    let response: ramflux_sdk::LocalBusAccountCreateResponse = serde_json::from_value(
        bus.request(None, "account", "account.itest_legacy.create", serde_json::to_value(request)?)
            .await?,
    )?;
    assert_eq!(response.local_account_id, spec.local_account_id);
    let transport = response.active_transport_kind.as_str();
    assert!(
        transport.starts_with("quic") || transport.starts_with("tcp"),
        "expected established quic*/tcp* transport, got {transport:?}",
    );
    Ok(response.principal_commitment)
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_add_contact(
    bus: &mut ramflux_sdk::LocalBusClient,
    account: &str,
    requester: &str,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let added = bus
        .request(
            Some(account.to_owned()),
            "contact",
            "contact.add",
            serde_json::to_value(ramflux_sdk::LocalBusContactAddRequest {
                link_id: format!("friend_link_s35_{requester}_{target}"),
                requester_id: requester.to_owned(),
                target_id: target.to_owned(),
            })?,
        )
        .await?;
    assert_eq!(added["state"], "accepted");
    Ok(())
}

#[cfg(all(test, feature = "realnet"))]
fn assert_s35_decrypted_body(
    received: &serde_json::Value,
    body: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let decrypted =
        received["decrypted_messages"].as_array().ok_or("missing S35 decrypted messages")?;
    let found = decrypted.iter().any(|message| {
        message["plaintext_body_base64"]
            .as_str()
            .and_then(|encoded| ramflux_protocol::decode_base64url(encoded).ok())
            .is_some_and(|bytes| bytes == body)
    });
    if found { Ok(()) } else { Err(format!("S35 decrypted body not found: {received}").into()) }
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_assert_encrypted_own_device_sync(
    primary: &mut ramflux_sdk::LocalBusClient,
    restored: &mut ramflux_sdk::LocalBusClient,
    commitment: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let envelope_id =
        format!("s35-own-{}", ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?));
    let text = b"s35 encrypted own-device sync";
    let submitted = primary
        .request(
            Some("bob_s35_account".to_owned()),
            "message",
            "message.submit",
            serde_json::to_value(ramflux_sdk::LocalBusMessageSubmitRequest {
                conversation_id: "conv_s35_own_sync".to_owned(),
                message_id: "msg_s35_own_sync".to_owned(),
                envelope_id: envelope_id.clone(),
                source_principal_id: "principal_s35_bob".to_owned(),
                sender_id: "bob_device_s35_a".to_owned(),
                recipient_device_id: Some("bob_device_s35_b".to_owned()),
                recipient_principal_commitment: Some(commitment.to_owned()),
                target_delivery_id: "target_s35_bob_b".to_owned(),
                encrypted_body_base64: String::new(),
                plaintext_body_base64: Some(ramflux_protocol::encode_base64url(text)),
                created_at: itest_now_unix_seconds(),
                ttl: 300,
                attachments: Vec::new(),
                federation: None,
            })?,
        )
        .await?;
    assert_eq!(submitted["envelope"]["envelope_id"], envelope_id);
    assert!(!serde_json::to_string(&submitted["envelope"])?.contains("conv_s35_own_sync"));
    let received = mvp_s35_wait_own_device_plaintext(restored, &envelope_id).await?;
    assert_s35_decrypted_body(&received, text)?;
    let message = received["decrypted_messages"]
        .as_array()
        .and_then(|messages| {
            messages
                .iter()
                .find(|message| message["entry"]["envelope"]["envelope_id"] == envelope_id)
        })
        .ok_or("missing Bob B own-device decrypted message")?;
    assert_eq!(message["sender_id"], "principal_s35_bob");
    assert_eq!(message["entry"]["envelope"]["source_principal_id"], "principal_s35_bob");
    assert_eq!(message["entry"]["envelope"]["source_device_id"], "bob_device_s35_a");
    assert_eq!(message["entry"]["envelope"]["target_delivery_id"], "target_s35_bob_b");
    assert_eq!(message["plaintext_body_base64"], ramflux_protocol::encode_base64url(text));
    Ok(())
}

#[cfg(all(test, feature = "realnet"))]
async fn mvp_s35_wait_own_device_plaintext(
    restored: &mut ramflux_sdk::LocalBusClient,
    envelope_id: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let received=restored.request(Some("bob_s35_account".to_owned()),"message","message.receive",serde_json::json!({"conversation_id":null,"limit":10,"auto_fetch_attachments":false})).await?;
        if received["decrypted_messages"].as_array().is_some_and(|messages| {
            messages
                .iter()
                .any(|message| message["entry"]["envelope"]["envelope_id"] == envelope_id)
        }) {
            return Ok(received);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("Bob B did not decrypt its own-device delivery: {received}").into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(all(test, feature = "realnet"))]
fn mvp_s35_rooted_auth(
    open: &ramflux_node_core::GatewayOpenFrame,
    principal: &str,
    epoch: u64,
    seed: [u8; 32],
    root: &str,
) -> Result<ramflux_node_core::GatewayAuthFrame, Box<dyn std::error::Error>> {
    let mut auth = mvp_s1_auth_frame_for_registered_device(open, principal, epoch, seed)?;
    auth.device_proof.ext.ext.insert("source_root_commitment".into(), serde_json::json!(root));
    auth.device_proof.signed.signature =
        ramflux_crypto::sign_protocol_object_with_seed(&auth.device_proof, seed)?;
    auth.signed_request.device_proof_hash = ramflux_crypto::blake3_256_base64url(
        ramflux_node_core::GATEWAY_DEVICE_PROOF_HASH_DOMAIN,
        &ramflux_protocol::canonical_json_bytes(&auth.device_proof)?,
    );
    auth.signed_request.signed.signature =
        ramflux_crypto::sign_protocol_object_with_seed(&auth.signed_request, seed)?;
    Ok(auth)
}
#[cfg(all(test, feature = "realnet"))]
fn mvp_s35_submit_frame(
    open: &ramflux_node_core::GatewayOpenFrame,
    mut envelope: ramflux_protocol::Envelope,
    root: &str,
    seed: [u8; 32],
) -> Result<ramflux_node_core::GatewaySubmitFrame, Box<dyn std::error::Error>> {
    mvp_s35_bind_source(&mut envelope, root, seed)?;
    let mut submit = mvp_s1_submit_frame(open, envelope)?;
    submit.signed_request.signed.signing_key_id = format!("device:{}", open.device_id);
    submit.signed_request.signed.signature =
        ramflux_crypto::sign_protocol_object_with_seed(&submit.signed_request, seed)?;
    Ok(submit)
}
#[cfg(all(test, feature = "realnet"))]
fn mvp_s35_bind_source(
    envelope: &mut ramflux_protocol::Envelope,
    root: &str,
    seed: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    envelope.ext.ext.insert("source_root_commitment".into(), serde_json::json!(root));
    envelope.signed.signing_key_id = format!("device:{}", envelope.source_device_id);
    envelope.signed.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
        &ramflux_protocol::envelope_sender_signed_bytes(envelope)?,
        seed,
    );
    Ok(())
}
#[cfg(all(test, feature = "realnet"))]
#[test]
fn s35_raw_frames_bind_known_roots_and_the_actual_device_keys()
-> Result<(), Box<dyn std::error::Error>> {
    for (principal, device, root_seed, seed) in [
        ("principal_s35_alice", "alice_device_s35", 0x45, 0x46),
        ("principal_s35_bob", "bob_device_s35_a", 0x35, 0x36),
        ("principal_s35_bob", "bob_device_s35_b", 0x35, 0x37),
    ] {
        let root = ramflux_crypto::create_identity_root(principal, [root_seed; 32]);
        let root = ramflux_crypto::identity_root_commitment(&root.signing_key.verifying_key());
        let mut open = mvp_s1_open_frame(None, 1_760_000_035, "root-binding");
        open.device_id = device.into();
        let auth = mvp_s35_rooted_auth(&open, principal, 1, [seed; 32], &root)?;
        assert_eq!(auth.device_proof.ext.ext["source_root_commitment"], root);
        let key = ramflux_crypto::public_key_base64url_from_seed([seed; 32]);
        ramflux_crypto::verify_canonical_signature(
            &ramflux_protocol::signed_bytes(&auth.device_proof)?,
            &auth.device_proof.signed.signature,
            &key,
        )?;
        ramflux_crypto::verify_canonical_signature(
            &ramflux_protocol::signed_bytes(&auth.signed_request)?,
            &auth.signed_request.signed.signature,
            &key,
        )?;
        assert_eq!(
            auth.signed_request.device_proof_hash,
            ramflux_crypto::blake3_256_base64url(
                ramflux_node_core::GATEWAY_DEVICE_PROOF_HASH_DOMAIN,
                &ramflux_protocol::canonical_json_bytes(&auth.device_proof)?
            )
        );
        let mut envelope = itest_envelope("rooted-envelope", "target");
        envelope.source_principal_id = principal.into();
        envelope.source_device_id = device.into();
        let submit = mvp_s35_submit_frame(&open, envelope, &root, [seed; 32])?;
        ramflux_crypto::verify_canonical_signature(
            &ramflux_protocol::signed_bytes(&submit.signed_request)?,
            &submit.signed_request.signed.signature,
            &key,
        )?;
        let envelope = submit.envelope;
        ramflux_crypto::verify_canonical_signature(
            &ramflux_protocol::envelope_sender_signed_bytes(&envelope)?,
            &envelope.signed.signature,
            &key,
        )?;
    }
    Ok(())
}
