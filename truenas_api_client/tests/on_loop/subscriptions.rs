use super::*;

/// A subscription's handler takes each update for its collection, from the first state that an event source sends
/// before the subscribe's answer until the subscription ends, and the session's event handler takes an update that no
/// subscription does. This catches a pending subscription that misses its first state, a handler that does not go back
/// after it runs, one that outlives its unsubscribe, and an update that no subscription takes reaching no one.
#[test]
fn a_subscription_takes_its_updates_until_it_ends() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let update = |id: u32| json!({ "msg": "changed", "collection": "pool.query", "id": id });
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["pool.query"]));
        w.send_notification("collection_update", update(1));
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification("collection_update", update(2));
        let (id, params) = w.expect_call("core.unsubscribe");
        assert_eq!(params, json!(["sub-1"]));
        w.respond_ok(&id, json!(null));
        w.send_notification("collection_update", update(3));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let sub = Rc::new(Cell::new(None));
        let (heard, ended, said) = (Rc::clone(&log), Rc::clone(&log), Rc::clone(&log));
        let (unsubscribing, subscribed) = (Rc::clone(&sub), Rc::clone(&sub));
        lp.api_on_event(sid, move |lp, event| {
            match event {
                ApiEvent::CollectionUpdate { update, .. } => said.borrow_mut().push(format!("event {:?}", update.id)),
                other => panic!("an event that no subscription takes: {other:?}"),
            }
            lp.api_close(sid);
        });
        lp.api_subscribe(
            sid,
            "pool.query",
            move |lp, update| {
                heard.borrow_mut().push(format!("update {:?}", update.id));
                if update.id == Some(json!(2)) {
                    let sub = unsubscribing.get().expect("subscribed by now");
                    let ended = Rc::clone(&ended);
                    lp.api_unsubscribe(sid, sub, move |_, done| {
                        done.expect("the unsubscribe");
                        ended.borrow_mut().push("unsubscribed".to_owned());
                    })
                    .expect("the unsubscribe");
                }
            },
            move |_, sub| {
                subscribed.set(Some(sub.expect("the subscribe")));
                log.borrow_mut().push("subscribed".to_owned());
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    let id = |id: u32| Some(json!(id));
    assert_eq!(
        *seen.borrow(),
        [
            format!("update {:?}", id(1)),
            "subscribed".to_owned(),
            format!("update {:?}", id(2)),
            "unsubscribed".to_owned(),
            format!("event {:?}", id(3)),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription to `*` takes the updates of every collection, which middlewared sends under their own names. This
/// catches a wildcard that is matched as a collection name.
#[test]
fn a_wildcard_subscription_takes_every_collection() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["*"]));
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification(
            "collection_update",
            json!({ "msg": "changed", "collection": "pool.query", "id": 1 }),
        );
        w.send_notification(
            "collection_update",
            json!({ "msg": "added", "collection": "core.get_jobs", "id": 2 }),
        );
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        lp.api_on_event(sid, |_, event| {
            panic!("an event that the wildcard did not take: {event:?}")
        });
        lp.api_subscribe(
            sid,
            "*",
            move |lp, update| {
                log.borrow_mut().push(format!("{} {:?}", update.collection, update.id));
                if update.id == Some(json!(2)) {
                    lp.api_close(sid);
                }
            },
            |_, sub| {
                sub.expect("the subscribe");
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    assert_eq!(
        *seen.borrow(),
        [
            format!("pool.query {:?}", Some(json!(1))),
            format!("core.get_jobs {:?}", Some(json!(2))),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription that middlewared ends (`notify_unsubscribed`) takes no more updates, and the session's event handler
/// hears the end with the server's error. This catches a subscription that outlives the server's end of it.
#[test]
fn a_subscription_that_the_server_ends_takes_no_more_updates() {
    let mock = serve_one(|mut w: Wire| {
        w.accept_session("/api/current");
        let update = |id: u32| json!({ "msg": "changed", "collection": "pool.query", "id": id });
        let (id, _) = w.expect_call("core.subscribe");
        w.respond_ok(&id, json!("sub-1"));
        w.send_notification("collection_update", update(1));
        w.send_notification(
            "notify_unsubscribed",
            json!({
                "collection": "pool.query",
                "error": {
                    "error": 5,
                    "errname": "EIO",
                    "reason": "the event source failed",
                    "trace": null,
                    "extra": null,
                },
            }),
        );
        w.send_notification("collection_update", update(2));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    lp.api_open(SessionOpts::default(), move |lp, opened| {
        let sid = opened.expect("the open");
        let said = Rc::clone(&log);
        lp.api_on_event(sid, move |lp, event| match event {
            ApiEvent::SubscriptionEnded { collection, error, .. } => {
                let reason = error.as_ref().and_then(|e| e["reason"].as_str()).map(str::to_owned);
                said.borrow_mut().push(format!("ended {collection}: {reason:?}"));
            }
            ApiEvent::CollectionUpdate { update, .. } => {
                said.borrow_mut().push(format!("event {:?}", update.id));
                lp.api_close(sid);
            }
            other => panic!("an event that the case does not expect: {other:?}"),
        });
        lp.api_subscribe(
            sid,
            "pool.query",
            move |_, update| {
                assert_eq!(
                    update.id,
                    Some(json!(1)),
                    "an update reached the subscription that the server ended"
                );
                log.borrow_mut().push(format!("update {:?}", update.id));
            },
            |_, sub| {
                sub.expect("the subscribe");
            },
        )
        .expect("the subscribe");
    })
    .expect("the open");
    let served = stop_when_served(lp.handle(), move || mock.join());
    lp.run().expect("run");
    assert_eq!(
        *seen.borrow(),
        [
            format!("update {:?}", Some(json!(1))),
            format!("ended pool.query: {:?}", Some("the event source failed")),
            format!("event {:?}", Some(json!(2))),
        ]
    );
    drop(lp);
    join(served);
}

/// A subscription whose future is dropped ends once the server has answered it, whether the answer comes after the
/// drop or before it. This catches a dropped subscribe future that leaves a subscription with nobody able to end it,
/// in either order.
#[test]
fn a_dropped_subscribe_future_ends_its_subscription() {
    let mock = serve_one(|mut w: Wire| {
        w.read_within(PATIENCE);
        w.accept_session("/api/current");
        let (first, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["first"]));
        let (second, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["second"]));
        w.respond_ok(&first, json!("ident-1"));
        w.respond_ok(&second, json!("ident-2"));
        w.send_notification("collection_update", json!({ "msg": "added", "collection": "second" }));
        for ident in ["ident-1", "ident-2"] {
            let (id, params) = w.expect_call("core.unsubscribe");
            assert_eq!(params, json!([ident]));
            w.respond_ok(&id, json!(null));
        }
        w.send_close(1000, "done");
        w.expect_close();
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let lp = RefCell::new(lp);
    let session = drive(&lp, async {
        let open = lp.borrow_mut().api_open_fut(SessionOpts::default());
        let session = open.await.expect("the open");
        // Dropped before its answer comes.
        drop(lp.borrow_mut().api_subscribe_fut(session, "first", |_, _| {}));
        let heard = Rc::new(Cell::new(false));
        let flag = Rc::clone(&heard);
        let second = lp
            .borrow_mut()
            .api_subscribe_fut(session, "second", move |_, _| flag.set(true));
        // The update follows the answer on the wire, so the future holds its answer, untaken, once it is heard.
        while !heard.get() {
            let nap = lp.borrow_mut().sleep(Duration::from_millis(5));
            nap.await;
        }
        drop(second);
        session
    });
    let served = stop_when_served(lp.borrow().handle(), move || mock.join());
    drive_until_stopped(&lp);
    settle(&mut lp.borrow_mut());
    assert!(
        !lp.borrow().api_is_open(session),
        "the server's close did not end the session"
    );
    drop(lp);
    join(served);
}

/// Two subscriptions of one session to one collection share one on the server, each handler hears an update once, and
/// the first to end leaves the other hearing. This catches a session that subscribes twice, where middlewared sends
/// each update of an event source once per subscription, and an unsubscribe that ends the other's handler with its
/// own.
#[test]
fn two_subscriptions_to_one_collection_share_one_on_the_server() {
    let (first_ended, ended) = mpsc::channel::<()>();
    let mock = serve_one(move |mut w: Wire| {
        w.read_within(PATIENCE);
        w.accept_session("/api/current");
        let (id, params) = w.expect_call("core.subscribe");
        assert_eq!(params, json!(["reporting.realtime"]));
        w.respond_ok(&id, json!("ident-1"));
        w.send_notification(
            "collection_update",
            json!({ "msg": "added", "collection": "reporting.realtime", "id": 1 }),
        );
        ended
            .recv_timeout(PATIENCE)
            .expect("the first subscription never ended");
        w.send_notification(
            "collection_update",
            json!({ "msg": "added", "collection": "reporting.realtime", "id": 2 }),
        );
        // The next call is the unsubscribe of the second, so a second subscribe fails here.
        let (id, params) = w.expect_call("core.unsubscribe");
        assert_eq!(params, json!(["ident-1"]));
        w.respond_ok(&id, json!(null));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let lp = RefCell::new(lp);
    let heard = Rc::new(RefCell::new(Vec::new()));
    let (one, two) = (Rc::clone(&heard), Rc::clone(&heard));
    let session = drive(&lp, async {
        let open = lp.borrow_mut().api_open_fut(SessionOpts::default());
        let session = open.await.expect("the open");
        let first = lp
            .borrow_mut()
            .api_subscribe_fut(session, "reporting.realtime", move |_, update| {
                one.borrow_mut().push(("first", update.id));
            });
        let second = lp
            .borrow_mut()
            .api_subscribe_fut(session, "reporting.realtime", move |_, update| {
                two.borrow_mut().push(("second", update.id));
            });
        let first = first.await.expect("the first subscription");
        let second = second.await.expect("the second subscription");
        while heard.borrow().len() < 2 {
            let nap = lp.borrow_mut().sleep(Duration::from_millis(5));
            nap.await;
        }
        let ended = lp.borrow_mut().api_unsubscribe_fut(session, first);
        ended.await.expect("the first unsubscribe");
        first_ended.send(()).expect("the mock");
        while heard.borrow().len() < 3 {
            let nap = lp.borrow_mut().sleep(Duration::from_millis(5));
            nap.await;
        }
        let ended = lp.borrow_mut().api_unsubscribe_fut(session, second);
        ended.await.expect("the second unsubscribe");
        session
    });
    assert_eq!(
        *heard.borrow(),
        [
            ("first", Some(json!(1))),
            ("second", Some(json!(1))),
            ("second", Some(json!(2)))
        ]
    );
    let served = stop_when_served(lp.borrow().handle(), move || mock.join());
    lp.borrow_mut().api_close(session);
    drive_until_stopped(&lp);
    drop(lp);
    join(served);
}

/// A subscription made while the last one to its collection is ending hears none of the updates that the ending one
/// still gets, and then hears its own from the first state on. This catches a waiting subscription that takes the
/// ending one's updates as its own, which repeats what an event source sends.
#[test]
fn a_subscription_waiting_for_the_last_to_end_hears_only_its_own_updates() {
    let mock = serve_one(|mut w: Wire| {
        w.read_within(PATIENCE);
        w.accept_session("/api/current");
        let update = |id: u32| json!({ "msg": "added", "collection": "reporting.realtime", "id": id });
        let (id, _) = w.expect_call("core.subscribe");
        w.respond_ok(&id, json!("ident-1"));
        let (id, params) = w.expect_call("core.unsubscribe");
        assert_eq!(params, json!(["ident-1"]));
        w.send_notification("collection_update", update(1));
        w.respond_ok(&id, json!(null));
        let (id, _) = w.expect_call("core.subscribe");
        w.send_notification("collection_update", update(2));
        w.respond_ok(&id, json!("ident-2"));
        let (id, params) = w.expect_call("core.unsubscribe");
        assert_eq!(params, json!(["ident-2"]));
        w.respond_ok(&id, json!(null));
        end(&mut w);
    });
    let Some((mut lp, _api)) = loop_or_skip(config(&mock)) else {
        return;
    };
    let _watchdog = watchdog(&mut lp);
    let lp = RefCell::new(lp);
    let heard = Rc::new(RefCell::new(Vec::new()));
    let (one, two) = (Rc::clone(&heard), Rc::clone(&heard));
    let session = drive(&lp, async {
        let open = lp.borrow_mut().api_open_fut(SessionOpts::default());
        let session = open.await.expect("the open");
        let first = lp
            .borrow_mut()
            .api_subscribe_fut(session, "reporting.realtime", move |_, update| {
                one.borrow_mut().push(("first", update.id));
            });
        let first = first.await.expect("the first subscription");
        let ending = lp.borrow_mut().api_unsubscribe_fut(session, first);
        let second = lp
            .borrow_mut()
            .api_subscribe_fut(session, "reporting.realtime", move |_, update| {
                two.borrow_mut().push(("second", update.id));
            });
        ending.await.expect("the first unsubscribe");
        let second = second.await.expect("the second subscription");
        let ended = lp.borrow_mut().api_unsubscribe_fut(session, second);
        ended.await.expect("the second unsubscribe");
        session
    });
    assert_eq!(*heard.borrow(), [("first", Some(json!(1))), ("second", Some(json!(2)))]);
    let served = stop_when_served(lp.borrow().handle(), move || mock.join());
    lp.borrow_mut().api_close(session);
    drive_until_stopped(&lp);
    drop(lp);
    join(served);
}
