use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aeron_client::{Aeron, Context as ClientContext, FragmentAssembler};
use aeron_common::error::OfferError;
use aeron_system_tests::{
    alloc_udp_ports, launch_driver, make_seq_payload, offer_retry_concurrent,
    offer_retry_exclusive, verify_seq_payload, wait_until, TestDir,
};

#[test]
fn multi_driver_unicast_pub_sub_fragmented_and_term_rotation() {
    let tmp = TestDir::new("md_unicast");
    let ports = alloc_udp_ports(2);

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    // 1. Concurrent publication with 4 KB fragmented messages
    let ch1 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let pub_conc = tx_cli.add_publication(&ch1, 1001).unwrap();
    let sub1 = rx_cli.add_subscription(&ch1, 1001).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_conc.is_connected() && sub1.is_connected()
    }));

    for seq in 0..8u64 {
        let msg = make_seq_payload(seq, 4000);
        offer_retry_concurrent(&pub_conc, &msg, Duration::from_secs(5));
    }
    let got1 = RefCell::new(Vec::<Vec<u8>>::new());
    let mut asm1 = FragmentAssembler::new(|d, _| got1.borrow_mut().push(d.to_vec()));
    assert!(wait_until(Duration::from_secs(5), || {
        sub1.poll(|d, h| asm1.on_fragment(d, h), 16);
        got1.borrow().len() == 8
    }));
    for (seq, payload) in got1.borrow().iter().enumerate() {
        verify_seq_payload(payload, seq as u64, 4000);
    }

    // 2. Exclusive publication with 160 x 1000 B messages rotating across 64 KB terms
    let ch2 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    let mut pub_excl = tx_cli.add_exclusive_publication(&ch2, 1002).unwrap();
    let sub2 = rx_cli.add_subscription(&ch2, 1002).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_excl.is_connected() && sub2.is_connected()
    }));

    let mut sent = 0usize;
    let mut recv = 0usize;
    let total = 160usize;
    assert!(wait_until(Duration::from_secs(10), || {
        if sent < total {
            let msg = make_seq_payload(sent as u64, 1000);
            if pub_excl.offer(&msg).is_ok() {
                sent += 1;
            }
        }
        sub2.poll(
            |d, _| {
                verify_seq_payload(d, recv as u64, 1000);
                recv += 1;
            },
            16,
        );
        recv == total
    }));
}

#[test]
fn multi_driver_buffer_claim_commit_and_abort_padding() {
    let tmp = TestDir::new("md_claim");
    let port = alloc_udp_ports(1)[0];

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let chan = format!("aeron:udp?endpoint=127.0.0.1:{port}");
    let mut pub_ = tx_cli.add_exclusive_publication(&chan, 1010).unwrap();
    let sub = rx_cli.add_subscription(&chan, 1010).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub.is_connected()
    }));

    let send_committed = |pub_: &mut aeron_client::ExclusivePublication, seq: u64| {
        let payload = make_seq_payload(seq, 128);
        let dl = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match pub_.try_claim(payload.len()) {
                Ok((_, mut claim)) => {
                    claim.put_bytes(&payload);
                    claim.commit();
                    break;
                }
                Err(_) if std::time::Instant::now() < dl => std::thread::yield_now(),
                Err(e) => panic!("try_claim failed: {e}"),
            }
        }
    };

    send_committed(&mut pub_, 0);

    // Explicit abort becomes padding on the wire and does not stall subsequent commits.
    let dl = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match pub_.try_claim(96) {
            Ok((_, claim)) => {
                claim.abort();
                break;
            }
            Err(_) if std::time::Instant::now() < dl => std::thread::yield_now(),
            Err(e) => panic!("try_claim abort failed: {e}"),
        }
    }

    send_committed(&mut pub_, 1);

    // Dropping an uncommitted BufferClaim auto-aborts on Drop.
    let dl = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match pub_.try_claim(96) {
            Ok((_, claim)) => {
                drop(claim);
                break;
            }
            Err(_) if std::time::Instant::now() < dl => std::thread::yield_now(),
            Err(e) => panic!("try_claim drop failed: {e}"),
        }
    }

    send_committed(&mut pub_, 2);

    let mut seen = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub.poll(|d, _| seen.push(d.to_vec()), 16);
        seen.len() == 3
    }));
    for (idx, pkt) in seen.iter().enumerate() {
        verify_seq_payload(pkt, idx as u64, 128);
    }
}

#[test]
fn multi_driver_multi_subscriber_stop_start_and_reconnect() {
    let tmp = TestDir::new("md_reconn");
    let ports = alloc_udp_ports(2);

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx1 = launch_driver(&tmp.sub("rx1"), |c| c);
    let mut drv_rx2 = Some(launch_driver(&tmp.sub("rx2"), |c| c));

    let avail_count = Arc::new(AtomicUsize::new(0));
    let avail_c = Arc::clone(&avail_count);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx1_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx1"))).unwrap();
    let rx2_cli = Aeron::connect(
        ClientContext::new()
            .set_aeron_dir(tmp.sub("rx2"))
            .set_available_image_handler(Arc::new(move |_| {
                avail_c.fetch_add(1, Ordering::AcqRel);
            })),
    )
    .unwrap();

    let mut pub_ = tx_cli
        .add_exclusive_publication("aeron:udp?control-mode=manual", 1020)
        .unwrap();
    let ep1 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let ep2 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    pub_.add_destination(&ep1).unwrap();
    pub_.add_destination(&ep2).unwrap();

    let sub1 = rx1_cli.add_subscription(&ep1, 1020).unwrap();
    let sub2 = rx2_cli.add_subscription(&ep2, 1020).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub1.is_connected() && sub2.is_connected()
    }));
    assert!(avail_count.load(Ordering::Acquire) >= 1);

    for seq in 0..5u64 {
        offer_retry_exclusive(&mut pub_, &make_seq_payload(seq, 64), Duration::from_secs(5));
    }

    let mut got1 = Vec::new();
    let mut got2 = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub1.poll(|d, _| got1.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 16);
        sub2.poll(|d, _| got2.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 16);
        got1.len() == 5 && got2.len() == 5
    }));
    assert_eq!(got1, vec![0, 1, 2, 3, 4]);
    assert_eq!(got2, vec![0, 1, 2, 3, 4]);

    // Shut down receiver 2 and recreate a fresh driver/client/subscriber on ep2.
    drop(sub2);
    rx2_cli.close();
    if let Some(mut d) = drv_rx2.take() {
        d.close();
    }

    let _drv_rx2b = launch_driver(&tmp.sub("rx2b"), |c| c);
    let rx2b_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx2b"))).unwrap();
    let sub2b = rx2b_cli.add_subscription(&ep2, 1020).unwrap();
    assert!(wait_until(Duration::from_secs(5), || sub2b.is_connected()));

    let mut sent = 5u64;
    let mut seen2b = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        if sent < 10 && pub_.offer(&make_seq_payload(sent, 64)).is_ok() {
            sent += 1;
        }
        sub1.poll(|d, _| got1.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 16);
        sub2b.poll(
            |d, _| seen2b.push(u64::from_le_bytes(d[..8].try_into().unwrap())),
            16,
        );
        got1.len() >= 10 && seen2b.contains(&9)
    }));
    assert_eq!(got1, (0..10).collect::<Vec<u64>>());
    assert!(seen2b.last().copied() == Some(9));
}

#[test]
fn multi_driver_mdc_dynamic_and_manual_destinations() {
    let tmp = TestDir::new("md_mdc");
    let ports = alloc_udp_ports(3);

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx1 = launch_driver(&tmp.sub("rx1"), |c| c);
    let _drv_rx2 = launch_driver(&tmp.sub("rx2"), |c| c);

    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx1_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx1"))).unwrap();
    let rx2_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx2"))).unwrap();

    // Part A: dynamic MDC fanout
    let ctrl_ep = format!("127.0.0.1:{}", ports[0]);
    let pub_dyn_ch = format!("aeron:udp?control={ctrl_ep}|control-mode=dynamic");
    let sub_dyn_ch = format!("aeron:udp?endpoint=127.0.0.1:0|control={ctrl_ep}|control-mode=dynamic");
    let mut pub_dyn = tx_cli.add_exclusive_publication(&pub_dyn_ch, 1030).unwrap();
    let sub_d1 = rx1_cli.add_subscription(&sub_dyn_ch, 1030).unwrap();
    let sub_d2 = rx2_cli.add_subscription(&sub_dyn_ch, 1030).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_dyn.is_connected() && sub_d1.is_connected() && sub_d2.is_connected()
    }));

    offer_retry_exclusive(&mut pub_dyn, &make_seq_payload(1, 64), Duration::from_secs(5));
    let mut d1_got = 0usize;
    let mut d2_got = 0usize;
    assert!(wait_until(Duration::from_secs(5), || {
        sub_d1.poll(|d, _| { verify_seq_payload(d, 1, 64); d1_got += 1; }, 4);
        sub_d2.poll(|d, _| { verify_seq_payload(d, 1, 64); d2_got += 1; }, 4);
        d1_got == 1 && d2_got == 1
    }));

    // Part B: manual MDC add_destination / remove_destination_by_id
    let ep_a = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    let ep_b = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[2]);
    let mut pub_man = tx_cli
        .add_exclusive_publication("aeron:udp?control-mode=manual", 1031)
        .unwrap();
    pub_man.add_destination(&ep_a).unwrap();
    let reg_b = pub_man.add_destination(&ep_b).unwrap();

    let sub_ma = rx1_cli.add_subscription(&ep_a, 1031).unwrap();
    let sub_mb = rx2_cli.add_subscription(&ep_b, 1031).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_man.is_connected() && sub_ma.is_connected() && sub_mb.is_connected()
    }));

    offer_retry_exclusive(&mut pub_man, &make_seq_payload(10, 64), Duration::from_secs(5));
    let mut a_seqs = Vec::new();
    let mut b_seqs = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_ma.poll(|d, _| a_seqs.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 4);
        sub_mb.poll(|d, _| b_seqs.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 4);
        a_seqs.len() == 1 && b_seqs.len() == 1
    }));

    pub_man.remove_destination_by_id(reg_b).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    offer_retry_exclusive(&mut pub_man, &make_seq_payload(11, 64), Duration::from_secs(5));
    assert!(wait_until(Duration::from_secs(5), || {
        sub_ma.poll(|d, _| a_seqs.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 4);
        a_seqs == vec![10, 11]
    }));
    std::thread::sleep(Duration::from_millis(50));
    sub_mb.poll(|d, _| b_seqs.push(u64::from_le_bytes(d[..8].try_into().unwrap())), 4);
    assert_eq!(b_seqs, vec![10]);
}

#[test]
fn multi_driver_mds_and_spy_simulated_connection() {
    let tmp = TestDir::new("md_mds_spy");
    let ports = alloc_udp_ports(3);

    let _drv_tx1 = launch_driver(&tmp.sub("tx1"), |c| c);
    let _drv_tx2 = launch_driver(&tmp.sub("tx2"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);

    let tx1_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx1"))).unwrap();
    let tx2_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx2"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    // 1. Multi-Destination-Subscription (MDS) pulling from two separate sender drivers
    let ep1 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let ep2 = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);
    let sub_mds = rx_cli
        .add_subscription("aeron:udp?control-mode=manual", 1040)
        .unwrap();
    sub_mds.add_destination(&ep1).unwrap();
    sub_mds.add_destination(&ep2).unwrap();

    let mut pub1 = tx1_cli.add_exclusive_publication(&ep1, 1040).unwrap();
    let mut pub2 = tx2_cli.add_exclusive_publication(&ep2, 1040).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub1.is_connected() && pub2.is_connected() && sub_mds.image_count() == 2
    }));

    offer_retry_exclusive(&mut pub1, &make_seq_payload(101, 64), Duration::from_secs(5));
    offer_retry_exclusive(&mut pub2, &make_seq_payload(202, 64), Duration::from_secs(5));

    let mut mds_vals = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_mds.poll(
            |d, _| mds_vals.push(u64::from_le_bytes(d[..8].try_into().unwrap())),
            8,
        );
        mds_vals.len() == 2
    }));
    mds_vals.sort_unstable();
    assert_eq!(mds_vals, vec![101, 202]);

    // 2. Spy simulated connection (ssc=true) progresses before any remote subscriber exists
    let ch_spy_pub = format!("aeron:udp?endpoint=127.0.0.1:{}|ssc=true", ports[2]);
    let ch_spy_sub = format!("aeron-spy:aeron:udp?endpoint=127.0.0.1:{}|ssc=true", ports[2]);
    let mut pub_ssc = tx1_cli.add_exclusive_publication(&ch_spy_pub, 1041).unwrap();
    let sub_spy = tx1_cli.add_subscription(&ch_spy_sub, 1041).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_ssc.is_connected() && sub_spy.is_connected()
    }));

    offer_retry_exclusive(&mut pub_ssc, &make_seq_payload(77, 64), Duration::from_secs(5));
    let mut spy_seen = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_spy.poll(|d, _| spy_seen.push(d.to_vec()), 4);
        spy_seen.len() == 1
    }));
    verify_seq_payload(&spy_seen[0], 77, 64);
}

#[test]
fn multi_driver_session_specific_and_specified_position_publication() {
    let tmp = TestDir::new("md_pos");
    let port = alloc_udp_ports(1)[0];

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_rx = launch_driver(&tmp.sub("rx"), |c| c);
    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let rx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("rx"))).unwrap();

    let pub_ch = format!(
        "aeron:udp?endpoint=127.0.0.1:{port}|session-id=4242|init-term-id=10|term-id=12|term-offset=4096|term-length=65536"
    );
    let mut pub_ = tx_cli.add_exclusive_publication(&pub_ch, 1050).unwrap();
    let sub_match = rx_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port}|session-id=4242"), 1050)
        .unwrap();
    let sub_other = rx_cli
        .add_subscription(&format!("aeron:udp?endpoint=127.0.0.1:{port}|session-id=9999"), 1050)
        .unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        pub_.is_connected() && sub_match.is_connected()
    }));
    let start_pos = pub_.position();
    assert_eq!(start_pos, 2 * 65_536 + 4096);

    let img = sub_match.image_at_index(0).unwrap();
    assert_eq!(img.session_id(), 4242);
    assert_eq!(img.initial_term_id(), 10);
    assert_eq!(img.join_position(), start_pos);

    offer_retry_exclusive(&mut pub_, &make_seq_payload(55, 64), Duration::from_secs(5));
    let mut seen = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        sub_match.poll(|d, _| seen.push(d.to_vec()), 4);
        seen.len() == 1
    }));
    verify_seq_payload(&seen[0], 55, 64);
    assert!(!sub_other.is_connected());
}

#[test]
fn multi_driver_flow_control_min_max_and_tagged() {
    let tmp = TestDir::new("md_fc");
    let ports = alloc_udp_ports(3);

    let _drv_tx = launch_driver(&tmp.sub("tx"), |c| c);
    let _drv_fast = launch_driver(&tmp.sub("fast"), |c| c);
    let _drv_slow = launch_driver(&tmp.sub("slow"), |c| c);

    let tx_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("tx"))).unwrap();
    let fast_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("fast"))).unwrap();
    let slow_cli = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("slow"))).unwrap();

    let ctrl_max = format!("127.0.0.1:{}", ports[0]);
    let pub_max_ch = format!("aeron:udp?control={ctrl_max}|control-mode=dynamic|fc=max");
    let sub_max_ch = format!("aeron:udp?endpoint=127.0.0.1:0|control={ctrl_max}|control-mode=dynamic");
    let mut pub_max = tx_cli.add_exclusive_publication(&pub_max_ch, 1060).unwrap();
    let sub_fast_max = fast_cli.add_subscription(&sub_max_ch, 1060).unwrap();
    let _sub_slow_max = slow_cli.add_subscription(&sub_max_ch, 1060).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_max.is_connected() && sub_fast_max.is_connected() && _sub_slow_max.is_connected()
    }));

    // Initial receiver window is 32 KB: fc=max progresses past 48 KB while slow receiver stays unpolled.
    let mut max_sent = 0u64;
    let mut max_recv = 0u64;
    assert!(wait_until(Duration::from_secs(10), || {
        if max_sent < 60 && pub_max.offer(&make_seq_payload(max_sent, 1000)).is_ok() {
            max_sent += 1;
        }
        sub_fast_max.poll(|d, _| { verify_seq_payload(d, max_recv, 1000); max_recv += 1; }, 16);
        max_recv == 60
    }));

    // fc=min must backpressure once the unpolled receiver's 32 KB window fills, then resume on drain.
    let ctrl_min = format!("127.0.0.1:{}", ports[1]);
    let pub_min_ch = format!("aeron:udp?control={ctrl_min}|control-mode=dynamic|fc=min,t:10s");
    let sub_min_ch = format!("aeron:udp?endpoint=127.0.0.1:0|control={ctrl_min}|control-mode=dynamic");
    let mut pub_min = tx_cli.add_exclusive_publication(&pub_min_ch, 1061).unwrap();
    let sub_fast_min = fast_cli.add_subscription(&sub_min_ch, 1061).unwrap();
    let sub_slow_min = slow_cli.add_subscription(&sub_min_ch, 1061).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_min.is_connected() && sub_fast_min.is_connected() && sub_slow_min.is_connected()
    }));

    let mut min_sent = 0u64;
    let mut hit_backpressure = false;
    let mut drained_fast = 0u64;
    let mut drained_slow = 0u64;
    assert!(wait_until(Duration::from_secs(5), || {
        sub_fast_min.poll(|_, _| drained_fast += 1, 16);
        match pub_min.offer(&make_seq_payload(min_sent, 1000)) {
            Ok(_) => {
                min_sent += 1;
                min_sent >= 120
            }
            Err(OfferError::BackPressured) => {
                hit_backpressure = true;
                true
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(2));
                false
            }
        }
    }));
    assert!(hit_backpressure, "expected fc=min to hit BackPressured when one receiver stalls");

    // Draining the slow receiver unblocks additional offers past the backpressure point.
    let min_target = (min_sent + 10).max(60);
    assert!(
        wait_until(Duration::from_secs(15), || {
            while min_sent < min_target && pub_min.offer(&make_seq_payload(min_sent, 1000)).is_ok()
            {
                min_sent += 1;
            }
            sub_fast_min.poll(|_, _| drained_fast += 1, 16);
            sub_slow_min.poll(|_, _| drained_slow += 1, 16);
            min_sent == min_target && drained_fast == min_target && drained_slow == min_target
        }),
        "min_sent={min_sent} drained_fast={drained_fast} drained_slow={drained_slow} target={min_target}"
    );

    // fc=tagged,g:1001 tracks the tagged subscriber and ignores an untagged stalled subscriber.
    let ctrl_tag = format!("127.0.0.1:{}", ports[2]);
    let pub_tag_ch = format!("aeron:udp?control={ctrl_tag}|control-mode=dynamic|fc=tagged,g:1001");
    let sub_tagged_ch =
        format!("aeron:udp?endpoint=127.0.0.1:0|control={ctrl_tag}|control-mode=dynamic|gtag=1001");
    let sub_untagged_ch =
        format!("aeron:udp?endpoint=127.0.0.1:0|control={ctrl_tag}|control-mode=dynamic");
    let mut pub_tag = tx_cli.add_exclusive_publication(&pub_tag_ch, 1062).unwrap();
    let sub_tag = fast_cli.add_subscription(&sub_tagged_ch, 1062).unwrap();
    let _sub_untag = slow_cli.add_subscription(&sub_untagged_ch, 1062).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        pub_tag.is_connected() && sub_tag.is_connected() && _sub_untag.is_connected()
    }));

    let mut tag_sent = 0u64;
    let mut tag_recv = 0u64;
    assert!(wait_until(Duration::from_secs(10), || {
        if tag_sent < 60 && pub_tag.offer(&make_seq_payload(tag_sent, 1000)).is_ok() {
            tag_sent += 1;
        }
        sub_tag.poll(|d, _| { verify_seq_payload(d, tag_recv, 1000); tag_recv += 1; }, 16);
        tag_recv == 60
    }));
}

#[test]
fn multi_driver_response_echo_and_publication_revoke() {
    let tmp = TestDir::new("md_revoke");
    let ports = alloc_udp_ports(2);

    let _drv_a = launch_driver(&tmp.sub("a"), |c| c);
    let _drv_b = launch_driver(&tmp.sub("b"), |c| c);
    let cli_a = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("a"))).unwrap();
    let cli_b = Aeron::connect(ClientContext::new().set_aeron_dir(tmp.sub("b"))).unwrap();

    let req_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[0]);
    let rsp_ch = format!("aeron:udp?endpoint=127.0.0.1:{}", ports[1]);

    let mut req_pub = cli_a.add_exclusive_publication(&req_ch, 1070).unwrap();
    let req_sub = cli_b.add_subscription(&req_ch, 1070).unwrap();
    let mut rsp_pub = cli_b.add_exclusive_publication(&rsp_ch, 1071).unwrap();
    let rsp_sub = cli_a.add_subscription(&rsp_ch, 1071).unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        req_pub.is_connected() && req_sub.is_connected() && rsp_pub.is_connected() && rsp_sub.is_connected()
    }));

    let ping_msg = make_seq_payload(42, 64);
    offer_retry_exclusive(&mut req_pub, &ping_msg, Duration::from_secs(5));
    let mut req_seen = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        req_sub.poll(|d, _| req_seen.push(d.to_vec()), 4);
        req_seen.len() == 1
    }));
    verify_seq_payload(&req_seen[0], 42, 64);

    offer_retry_exclusive(&mut rsp_pub, &req_seen[0], Duration::from_secs(5));
    let mut rsp_seen = Vec::new();
    assert!(wait_until(Duration::from_secs(5), || {
        rsp_sub.poll(|d, _| rsp_seen.push(d.to_vec()), 4);
        rsp_seen.len() == 1
    }));
    verify_seq_payload(&rsp_seen[0], 42, 64);

    let img = req_sub.image_at_index(0).unwrap();
    req_pub.revoke().unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        img.is_publication_revoked()
    }));
}
