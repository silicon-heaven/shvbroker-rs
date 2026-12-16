use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::brokerimpl::{BrokerImpl, LastLogin, Peer, Policies, Policy, Subscription};
use crate::sql;

use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use flexi_logger::LogSpecification;
use shvproto::{Map, RpcValue};
use shvrpc::metamethod::AccessLevel;
use shvrpc::rpcframe::RpcFrame;
use shvrpc::{RpcMessage, RpcMessageMetaTags};
use shvrpc::rpc::SubscriptionParam;
use shvrpc::rpcmessage::{PeerId, Response, RpcError, RpcErrorCode, RqId};
use shvrpc::util::join_path;
use smol::Executor;
use crate::brokerimpl::{BrokerToPeerMessage, PeerKind, BrokerCommand};
use crate::config::{AccessConfig, AccessRule, BrokerConfig, Mount, Password, Role, SharedBrokerConfig, User};
use crate::shvnode::{METH_APPLY_ACCESS_CONFIG_TO_DATABASE, METH_CHANGE_PASSWORD, METH_DIR, METH_LS, METH_PING, METH_SET_VALUE, METH_SET_VERBOSITY, METH_SUBSCRIBE, METH_UNSUBSCRIBE, METH_VALUE};

struct CallCtx {
    writer: UnboundedSender<BrokerCommand>,
    reader: UnboundedReceiver<BrokerToPeerMessage>,
    peer_id: PeerId,
}
async fn call2(shv_path: &str, method: &str, param: Option<RpcValue>, ctx: &mut CallCtx, resp_rq_id: Option<RqId>) -> Result<(RqId, RpcValue), RpcError> {
    let rq = RpcMessage::new_request(shv_path, method).with_param(param);
    let rqid = resp_rq_id.map_or_else(|| rq.request_id(), Some);
    let frame = RpcFrame::from_rpcmessage(&rq).expect("valid message");
    println!("request: {}", frame.to_rpcmesage().unwrap());
    ctx.writer.unbounded_send(BrokerCommand::FrameReceived { originating_peer_id: ctx.peer_id, frame }).unwrap();
    let retval = loop {
        let msg = ctx.reader.recv().await.unwrap();
        let msg = match msg {
            BrokerToPeerMessage::SendFrame(frame) => { frame.to_rpcmesage().unwrap() }
            BrokerToPeerMessage::DisconnectByBroker { .. } => {
                panic!("unexpected message: {msg:?}");
            }
        };
        if msg.request_id() == rqid {
            match msg.response() {
                Ok(response) => {
                    match response {
                        Response::Success(v) => {
                            break Ok(v.clone());
                        }
                        Response::Delay(_) => {
                            println!("ignoring delay response: {msg}");
                        }
                    }
                }
                Err(e) => {
                    println!("error response: {msg}");
                    break Err(e);
                }
            }
        } else {
            // ignore RPC requests which might be issued after subscribe call
            println!("ignoring message with different request id: {msg}");
        }
    };
    retval.map(|v| (rqid.unwrap_or_default(), v))
}

async fn call(shv_path: &str, method: &str, param: Option<RpcValue>, ctx: &mut CallCtx) -> Result<RpcValue, RpcError> {
    let ret = call2(shv_path, method, param, ctx, None).await;
    ret.map(|(_rqid, val)| val )
}

smol_macros::test! {
    async fn test_broker_loop_as_user_async(ex: Arc<Executor<'_>>) {
        let config = BrokerConfig { use_access_db: true, ..Default::default() };
        let (sql_connection, access_config, policies, last_login) = sql::migrate_sqlite_connection(&Path::new(":memory:").to_path_buf(), &config.access, &config.policies, crate::config::AccessDbInit::Merge).await.unwrap();
        let config = SharedBrokerConfig::new(config);
        let (broker_sender, broker_receiver) = unbounded();
        let broker = BrokerImpl::new(config, access_config, last_login, policies, broker_sender.clone(), Some(sql_connection), Arc::new(RwLock::new(LogSpecification::info())), ex.clone());
        let broker_task = ex.clone().spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex));

        let (peer_writer, peer_reader) = unbounded::<BrokerToPeerMessage>();
        let peer_id = 2;

        let mut call_ctx = CallCtx {
            writer: broker_sender.clone(),
            reader: peer_reader,
            peer_id,
        };

        // login
        let user = "user";
        //let password = "admin";
        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id,
            peer_kind: PeerKind::Device{
                user: user.to_string(),
                device_id: None,
                mount_point: None,
            },
            sender: peer_writer.clone(), result_sender: None })
            .unwrap();

        let resp = call(".broker", "ls", Some("access".into()), &mut call_ctx).await.unwrap();
        assert_eq!(resp, RpcValue::from(true));

        let client_app_path = format!(".broker/client/{peer_id}/.app");
        for (path, method) in [
            (".broker/client", METH_LS),
            (".broker/client", METH_DIR),
            (client_app_path.as_str(), METH_PING),
        ] {
            let err = call(path, method, None, &mut call_ctx).await.expect_err("The client subtree requires SuperService");
            assert_eq!(err.code, RpcErrorCode::PermissionDenied.into());
        }

        let resp = call(".broker/access/users", "ls", None, &mut call_ctx).await;
        // viewer cannot list users
        assert!(resp.is_err());

        // test current client info
        let resp = call(".broker/currentClient", "info", None, &mut call_ctx).await.unwrap();
        let m = resp.as_map();
        assert_eq!(m.get("clientId").unwrap(), &RpcValue::from(2));
        assert_eq!(m.get("mountPoint").unwrap(), &RpcValue::from(""));
        assert_eq!(m.get("userName").unwrap(), &RpcValue::from(user));
        assert_eq!(m.get("subscriptions").unwrap(), &RpcValue::from(shvproto::Map::new()));

        let resp = call(".broker", METH_SET_VERBOSITY, Some("=D".into()), &mut call_ctx).await;
        assert!(resp.is_err());

        // subscriptions
        let subs_ri = "shv/**:*";
        let subs = SubscriptionParam { ri: subs_ri.parse().unwrap(), ttl: None };
        {
            // subscribe
            let result = call(".broker/currentClient", METH_SUBSCRIBE, Some(subs.to_rpcvalue()), &mut call_ctx).await.unwrap();
            assert!(result.as_bool());
            // cannot subscribe the same twice
            let result = call(".broker/currentClient", METH_SUBSCRIBE, Some(subs.to_rpcvalue()), &mut call_ctx).await.unwrap();
            assert!(!result.as_bool());
            let resp = call(".broker/currentClient", "subscriptions", None, &mut call_ctx).await.unwrap();
            let subs_map = resp.as_map();
            // let s = format!("{:?}", subs_map);
            assert_eq!(subs_map.len(), 1);
            assert_eq!(subs_map.first_key_value().unwrap().0, subs_ri);
        }
        {
            call(".broker/currentClient", METH_UNSUBSCRIBE, Some(subs.to_rpcvalue()), &mut call_ctx).await.unwrap();
            let resp = call(".broker/currentClient", "info", None, &mut call_ctx).await.unwrap();
            let subs = resp.as_map().get("subscriptions").unwrap();
            let subs_map = subs.as_map();
            assert_eq!(subs_map.len(), 0);
        }
        {
            // change password success
            let param: RpcValue = vec![RpcValue::from("user"), "even_better_password".into()].into();
            let resp = call(".broker/currentClient", METH_CHANGE_PASSWORD, Some(param), &mut call_ctx).await.unwrap();
            assert_eq!(resp.as_int(), 1);

            // change password wrong password
            let param: RpcValue = vec![RpcValue::from("user"), "the_best_password_ever".into()].into();
            let resp = call(".broker/currentClient", METH_CHANGE_PASSWORD, Some(param), &mut call_ctx).await;
            assert!(resp.is_err());
        }

        broker_task.cancel().await;
    }
}

smol_macros::test! {
    async fn test_broker_loop_as_admin_async(ex: Arc<Executor<'_>>) {
        let config = BrokerConfig { use_access_db: true, ..Default::default() };
        let (sql_connection, access_config, mut policies, last_login) = sql::migrate_sqlite_connection(&Path::new(":memory:").to_path_buf(), &config.access, &config.policies, crate::config::AccessDbInit::Merge).await.unwrap();

        policies.set_policy("su", Some(Policy {
            allowed_ip: None,
            allowed_mounts: vec!["test/device".to_string()],
            can_mount_via_device_id: true,
        }), &sql_connection).await.unwrap();

        let config = SharedBrokerConfig::new(config);
        let (broker_sender, broker_receiver) = unbounded();
        let log_specification = Arc::new(RwLock::new(LogSpecification::info()));
        let broker = BrokerImpl::new(config, access_config, last_login, policies, broker_sender.clone(), Some(sql_connection), log_specification.clone(), ex.clone());
        let broker_task = ex.clone().spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex));

        let (peer_writer, peer_reader) = unbounded::<BrokerToPeerMessage>();
        let peer_id = 2;

        let mut call_ctx = CallCtx {
            writer: broker_sender.clone(),
            reader: peer_reader,
            peer_id,
        };

        // login
        let user = "admin";
        //let password = "admin";
        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id,
            peer_kind: PeerKind::Device{
                user: user.to_string(),
                device_id: None,
                mount_point: Some("test/device".to_string()),
            },
            sender: peer_writer.clone(), result_sender: None }).unwrap();
        /*
        lsmod cannot be received because it is not subscribed
        loop {
            if let BrokerToPeerMessage::SendFrame(frame) = call_ctx.reader.recv().await.unwrap() {
                if frame.method() == Some(SIG_LSMOD) {
                    assert_eq!(frame.shv_path(), Some("test"));
                    assert_eq!(frame.source(), Some("ls"));
                    let msg = frame.to_rpcmesage().unwrap();
                    assert_eq!(msg.param().unwrap().as_map(), &Map::from([("device".to_string(), true.into())]));
                    break
                }
            }
        }
        */
        let resp = call(".broker", "ls", Some("access".into()), &mut call_ctx).await.unwrap();
        assert_eq!(resp, RpcValue::from(true));
        let resp = call(".broker/client", METH_LS, None, &mut call_ctx).await.unwrap();
        assert_eq!(resp, RpcValue::from(vec![peer_id.to_string()]));
        let methods = call(".broker/client", METH_DIR, Some(true.into()), &mut call_ctx).await.unwrap();
        for name in [METH_DIR, METH_LS] {
            let method = methods.as_list().iter().map(RpcValue::as_map)
                .find(|method| method.get("name").is_some_and(|value| value.as_str() == name))
                .expect("dir must list dir and ls");
            assert_eq!(method.get("access"), Some(&RpcValue::from(AccessLevel::SuperService as i32)));
        }
        let resp = call(".broker", METH_SET_VERBOSITY, Some(".=E,shvbroker::peer=D,*=I,Access=O,=W".into()), &mut call_ctx).await.unwrap();
        assert_eq!(resp, RpcValue::null());
        {
            let log_specification = log_specification.read().unwrap();
            assert!(log_specification.enabled(log::Level::Debug, "shvbroker::peer"));
            assert!(!log_specification.enabled(log::Level::Debug, "shvbroker::brokerimpl"));
            assert_eq!(log_specification.level_for_module(None), Some(log::LevelFilter::Warn));
            assert_eq!(log_specification.level_for_module(Some("*")), Some(log::LevelFilter::Info));
            assert_eq!(log_specification.level_for_module(Some("Access")), Some(log::LevelFilter::Off));
        }
        let resp = call(".broker/access", "ls", None, &mut call_ctx).await.unwrap();
        assert!(resp.is_list());
        assert!(resp.as_list().iter().any(|s| s.as_str() == "mounts"));
        let resp = call(".broker/acce", "ls", None, &mut call_ctx).await;
        assert!(resp.is_err());

        // device should be mounted as 'shv/dev/test'
        let resp = call("test", "ls", Some("device".into()), &mut call_ctx).await.unwrap();
        assert_eq!(resp, RpcValue::from(true));

        // test current client info
        let resp = call(".broker/currentClient", "info", None, &mut call_ctx).await.unwrap();
        let m = resp.as_map();
        assert_eq!(m.get("clientId").unwrap(), &RpcValue::from(2));
        assert_eq!(m.get("mountPoint").unwrap(), &RpcValue::from("test/device"));
        assert_eq!(m.get("userName").unwrap(), &RpcValue::from(user));
        assert_eq!(m.get("subscriptions").unwrap(), &RpcValue::from(shvproto::Map::new()));

        let config = BrokerConfig::default();
        let users: Vec<_> = config.access.users().keys().map(ToString::to_string).collect();
        let roles: Vec<_> = config.access.roles().keys().map(ToString::to_string).collect();
        // access/mounts
        {
            let path = ".broker/access/mounts";
            {
                let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                let list = resp.as_list();
                assert_eq!(list, RpcValue::from(["test-child-broker","test-device"].to_vec()).as_list());
                let resp = call(&join_path(path, "test-device"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let mount1 = Mount::try_from(&resp).unwrap();
                let mount2 = Mount { mount_point: "test/device".to_string(), description: "Testing device mount-point".to_string() };
                assert_eq!(mount1, mount2);
            }
            {
                let mount = Mount{ mount_point: "foo".to_string(), description: "bar".to_string() };
                call(path, METH_SET_VALUE, Some(vec!["baz".into(), shvproto::to_rpcvalue(&mount).unwrap()].into()), &mut call_ctx).await.unwrap();
                let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                let list = resp.as_list();
                assert_eq!(list, RpcValue::from(["baz", "test-child-broker","test-device"].to_vec()).as_list());
                let resp = call(&join_path(path, "baz"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                assert_eq!(mount, Mount::try_from(&resp).unwrap());
            }

            // access/users
            {
                let path = ".broker/access/users";
                {
                    let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                    let list = resp.as_list();
                    assert_eq!(list, RpcValue::from(users.clone()).as_list());
                    let resp = call(&join_path(path, "test"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                    let user = User::try_from(&resp).unwrap();
                    let expected = User { password: Password::Plain("test".into()), roles: vec!["tester".into()], deactivated: false, expires: None, deactivated_reason: None };
                    assert_eq!(user, expected);
                }
                {
                    let user = User { password: Password::Plain("foo".into()), roles: vec!["bar".into()], deactivated: false, expires: None, deactivated_reason: None };
                    call(path, METH_SET_VALUE, Some(vec!["baz".into(), shvproto::to_rpcvalue(&user).unwrap()].into()), &mut call_ctx).await.unwrap();
                    let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                    let list = resp.as_list();
                    let mut users = users;
                    users.push("baz".to_string());
                    users.sort();
                    assert_eq!(list, RpcValue::from(users).as_list());
                    let resp = call(&join_path(path, "baz"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                    assert_eq!(user, User::try_from(&resp).unwrap());
                }
            }

            // access/roles
            {
                let path = ".broker/access/roles";
                {
                    let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                    let list = resp.as_list();
                    assert_eq!(list, RpcValue::from(roles.clone()).as_list());
                    let resp = call(&join_path(path, "tester"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                    let role = Role::try_from(&resp).unwrap();
                    let expected = config.access.access_role("tester").unwrap();
                    assert_eq!(&role, expected);
                }
                {
                    let role = Role { roles: vec!["foo".into()], access: vec![AccessRule{ shv_ri: "bar/**:*".parse().unwrap(), grant: "cfg".into() }], profile: None };
                    call(path, METH_SET_VALUE, Some(vec!["baz".into(), shvproto::to_rpcvalue(&role).unwrap()].into()), &mut call_ctx).await.unwrap();
                    let resp = call(path, METH_LS, None, &mut call_ctx).await.unwrap();
                    let list = resp.as_list();
                    let mut roles = roles;
                    roles.push("baz".to_string());
                    roles.sort();
                    assert_eq!(list, RpcValue::from(roles).as_list());
                    let resp = call(&join_path(path, "baz"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                    assert_eq!(role, Role::try_from(&resp).unwrap());
                }
            }

            {
                let path = ".broker/access/users";
                let updated_user = User { password: Password::Plain("updated-test-password".into()), roles: vec!["tester".into()], deactivated: false, expires: None, deactivated_reason: None };
                call(path, METH_SET_VALUE, Some(vec!["test".into(), shvproto::to_rpcvalue(&updated_user).unwrap()].into()), &mut call_ctx).await.unwrap();
                call(path, METH_SET_VALUE, Some(vec!["viewer".into(), RpcValue::null()].into()), &mut call_ctx).await.unwrap();
                let extra_user = User { password: Password::Plain("extra-user-password".into()), roles: vec!["client".into()], deactivated: false, expires: None, deactivated_reason: None };
                call(path, METH_SET_VALUE, Some(vec!["extra-user".into(), shvproto::to_rpcvalue(&extra_user).unwrap()].into()), &mut call_ctx).await.unwrap();
            }

            {
                let path = ".broker/access/roles";
                let updated_role = Role { roles: vec!["foo".into()], access: vec![AccessRule{ shv_ri: "foo/**:*".parse().unwrap(), grant: "cfg".into() }], profile: None };
                call(path, METH_SET_VALUE, Some(vec!["tester".into(), shvproto::to_rpcvalue(&updated_role).unwrap()].into()), &mut call_ctx).await.unwrap();
                let extra_role = Role { roles: vec!["client".into()], access: vec![], profile: None };
                call(path, METH_SET_VALUE, Some(vec!["extra-role".into(), shvproto::to_rpcvalue(&extra_role).unwrap()].into()), &mut call_ctx).await.unwrap();
            }

            {
                let path = ".broker/access/mounts";
                let updated_mount = Mount{ mount_point: "foo/updated-test-device".to_string(), description: "updated test mount".to_string() };
                call(path, METH_SET_VALUE, Some(vec!["test-device".into(), shvproto::to_rpcvalue(&updated_mount).unwrap()].into()), &mut call_ctx).await.unwrap();
                let extra_mount = Mount{ mount_point: "extra/mount".to_string(), description: "extra mount".to_string() };
                call(path, METH_SET_VALUE, Some(vec!["extra-mount".into(), shvproto::to_rpcvalue(&extra_mount).unwrap()].into()), &mut call_ctx).await.unwrap();
            }

            {
                let path = ".broker/access/policies";
                call(path, METH_SET_VALUE, Some(vec!["client".into(), RpcValue::null()].into()), &mut call_ctx).await.unwrap();
                let extra_policy = Policy {
                    allowed_ip: None,
                    allowed_mounts: vec!["extra/mount".to_string()],
                    can_mount_via_device_id: false,
                };
                let extra_policy_rv = shvproto::to_rpcvalue(&extra_policy).unwrap();
                call(path, METH_SET_VALUE, Some(vec!["extra-policy".into(), extra_policy_rv].into()), &mut call_ctx).await.unwrap();
            }

            let updated_rows = call(".broker", METH_APPLY_ACCESS_CONFIG_TO_DATABASE, None, &mut call_ctx).await.unwrap();
            assert!(updated_rows.as_bool());

            {
                let path = ".broker/access/users";
                let resp = call(&join_path(path, "test"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let test_user = User::try_from(&resp).unwrap();
                let expected_test_user = config.access.access_user("test").unwrap();
                assert_eq!(&test_user, expected_test_user);

                let resp = call(&join_path(path, "viewer"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let viewer_user = User::try_from(&resp).unwrap();
                let expected_viewer_user = config.access.access_user("viewer").unwrap();
                assert_eq!(&viewer_user, expected_viewer_user);

                let resp = call(&join_path(path, "extra-user"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let extra_user = User::try_from(&resp).unwrap();
                let expected_extra_user = User { password: Password::Plain("extra-user-password".into()), roles: vec!["client".into()], deactivated: false, expires: None, deactivated_reason: None };
                assert_eq!(extra_user, expected_extra_user);
            }

            {
                let path = ".broker/access/roles";
                let resp = call(&join_path(path, "tester"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let tester_role = Role::try_from(&resp).unwrap();
                let expected_tester_role = config.access.access_role("tester").unwrap();
                assert_eq!(&tester_role, expected_tester_role);

                let resp = call(&join_path(path, "extra-role"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let extra_role = Role::try_from(&resp).unwrap();
                let expected_extra_role = Role { roles: vec!["client".into()], access: vec![], profile: None };
                assert_eq!(extra_role, expected_extra_role);
            }

            {
                let path = ".broker/access/mounts";
                let resp = call(&join_path(path, "test-device"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let test_mount = Mount::try_from(&resp).unwrap();
                let expected_test_mount = config.access.access_mount("test-device").unwrap();
                assert_eq!(&test_mount, expected_test_mount);

                let resp = call(&join_path(path, "extra-mount"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let extra_mount = Mount::try_from(&resp).unwrap();
                let expected_extra_mount = Mount { mount_point: "extra/mount".to_string(), description: "extra mount".to_string() };
                assert_eq!(extra_mount, expected_extra_mount);
            }

            {
                let path = ".broker/access/policies";
                let resp = call(&join_path(path, "su"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let su_policy: Policy = shvproto::from_rpcvalue(&resp).unwrap();
                let expected_su_policy = config.policies.access_policy("su").unwrap();
                assert_eq!(&su_policy, expected_su_policy);

                let resp = call(&join_path(path, "client"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let client_policy: Policy = shvproto::from_rpcvalue(&resp).unwrap();
                let expected_client_policy = config.policies.access_policy("client").unwrap();
                assert_eq!(&client_policy, expected_client_policy);

                let resp = call(&join_path(path, "extra-policy"), METH_VALUE, None, &mut call_ctx).await.unwrap();
                let extra_policy: Policy = shvproto::from_rpcvalue(&resp).unwrap();
                let expected_extra_policy = Policy {
                    allowed_ip: None,
                    allowed_mounts: vec!["extra/mount".to_string()],
                    can_mount_via_device_id: false,
                };
                assert_eq!(extra_policy, expected_extra_policy);
            }
        }
        broker_task.cancel().await;
    }

}

smol_macros::test! {
    async fn test_update_access_database_from_config_file_without_access_db_async(ex: Arc<Executor<'_>>) {
        let config = BrokerConfig::default();
        let access = config.access.clone();
        let policies = config.policies.clone();
        let config = SharedBrokerConfig::new(config);
        let (broker_sender, broker_receiver) = unbounded();
        let broker = BrokerImpl::new(config, access, LastLogin::default(), policies, broker_sender.clone(), None, Arc::new(RwLock::new(LogSpecification::info())), ex.clone());
        let broker_task = ex.clone().spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex));

        let (peer_writer, peer_reader) = unbounded::<BrokerToPeerMessage>();
        let peer_id = 3;

        let mut call_ctx = CallCtx {
            writer: broker_sender.clone(),
            reader: peer_reader,
            peer_id,
        };

        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id,
            peer_kind: PeerKind::Client{
                user: "admin".to_string(),
            },
            sender: peer_writer.clone(), result_sender: None })
            .unwrap();

        let resp = call(".broker", METH_APPLY_ACCESS_CONFIG_TO_DATABASE, None, &mut call_ctx).await;
        assert!(resp.is_err());

        broker_task.cancel().await;
    }
}

smol_macros::test! {
    async fn test_tunnel_loop_async(ex: Arc<Executor<'_>>) {
        let mut config = BrokerConfig::default();
        config.tunnelling.enabled = true;
        let config = SharedBrokerConfig::new(config);
        let access = config.access.clone();
        let (broker_sender, broker_receiver) = unbounded();
        let broker = BrokerImpl::new(config, access, LastLogin::default(), Policies::default(), broker_sender.clone(), None, Arc::new(RwLock::new(LogSpecification::info())), ex.clone());
        let broker_task = ex.spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex.clone()));

        let (peer_writer, peer_reader) = unbounded::<BrokerToPeerMessage>();
        let peer_id = 3;

        let mut call_ctx = CallCtx {
            writer: broker_sender.clone(),
            reader: peer_reader,
            peer_id,
        };

        // login
        let user = "test";
        //let password = "test";
        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id,
            peer_kind: PeerKind::Client{ user: user.to_string() },
            sender: peer_writer.clone(), result_sender: None }).unwrap();

        let tunid = call(".app/tunnel", "create", None, &mut call_ctx).await;
        // host param is missing
        assert!(tunid.is_err());

        let param = Map::from([("host".to_string(), "localhost:54321".into())]);
        let tunid = call(".app/tunnel", "create", Some(param.into()), &mut call_ctx).await;
        // service not running
        assert_eq!(tunid.err().unwrap().code, RpcErrorCode::MethodCallException.into());

        // echo loop
        const ECHO_LOOP_ADDRESS: &str = "localhost:8888";
        ex.clone().spawn(async move {
            let listener = smol::net::TcpListener::bind(ECHO_LOOP_ADDRESS).await.unwrap();
            println!("Echo server is listening on {}", listener.local_addr().unwrap());

            while let Some(stream) = listener.incoming().next().await {
                match stream {
                    Ok(mut socket) => {
                        let addr = socket.peer_addr().unwrap();
                        println!("New connection from: {addr}");

                        ex.spawn(async move {
                            let mut buffer = vec![0; 1024];

                            loop {
                                match socket.read(&mut buffer).await {
                                    Ok(0) => {
                                        println!("Connection closed by client: {addr}");
                                        return;
                                    }
                                    Ok(n) => {
                                        if socket.write_all(&buffer[..n]).await.is_err() {
                                            println!("Failed to send data to: {addr}");
                                            return;
                                        }
                                    }
                                    Err(e) => {
                                        println!("Error reading from {addr}: {e}");
                                        return;
                                    }
                                }
                            }
                        }).detach();
                    }
                    Err(e) => println!("Connection failed: {e}"),
                }
            }
        }).detach();

        // Wait for the echo loop to initialize
        async fn wait_for_server(address: &str, timeout: std::time::Duration) {
            let start = std::time::Instant::now();
            while start.elapsed() < timeout {
                if smol::net::TcpStream::connect(address).await.is_ok() {
                    return;
                }
                smol::Timer::after(std::time::Duration::from_millis(200)).await;
            }
            panic!("Could not connect to: {address}");
        }
        wait_for_server(ECHO_LOOP_ADDRESS, std::time::Duration::from_secs(3)).await;

        let param = Map::from([("host".to_string(), ECHO_LOOP_ADDRESS.into())]);
        let tunid = call(".app/tunnel", "create", Some(param.into()), &mut call_ctx).await.unwrap();
        assert!(tunid.is_string());

        let tunid = tunid.as_str();

        let res = call(".app/tunnel", "ls", None, &mut call_ctx).await.unwrap();
        assert_eq!(res.as_list(), &[tunid.into()].to_vec());
        let res = call(".app/tunnel", "ls", Some(tunid.into()), &mut call_ctx).await.unwrap();
        assert!(res.as_bool());

        let data: &[u8] = b"hello";
        let (tun_rq_id, res) = call2(&format!(".app/tunnel/{tunid}"), "write", Some(data.into()), &mut call_ctx, None).await.unwrap();
        assert_eq!(res.as_blob(), data);

        let data: &[u8] = b"tunnel";
        let (_, res) = call2(&format!(".app/tunnel/{tunid}"), "write", Some(data.into()), &mut call_ctx, Some(tun_rq_id)).await.unwrap();
        assert_eq!(res.as_blob(), data);

        let res = call(&format!(".app/tunnel/{tunid}"), "close", None, &mut call_ctx).await.unwrap();
        assert!(res.as_bool());

        let res = call(".app/tunnel", "ls", None, &mut call_ctx).await.unwrap();
        assert_eq!(res.as_list().as_slice(), []);

        broker_task.cancel().await;
    }
}

smol_macros::test! {
    async fn test_sql_values_with_quotes_roundtrip_async() {
        let db_dir = std::env::temp_dir().join(format!("shvbroker-test-quotes-{}", std::process::id()));
        let db_file = db_dir.join("shvbroker.sqlite");
        std::fs::remove_dir_all(&db_dir).ok();
        let config = BrokerConfig { use_access_db: true, ..Default::default() };

        let mount_id = "dev'ice";
        let mount = Mount { mount_point: "test/it's".to_string(), description: "O'Brien's \"device\"; DROP TABLE mounts; --".to_string() };
        {
            let (sql_connection, mut access, _, _) = sql::migrate_sqlite_connection(&db_file, &config.access, &config.policies, crate::config::AccessDbInit::Merge).await.unwrap();
            access.set_access_mount(mount_id, Some(mount.clone()), &sql_connection).await.unwrap();
            let mut mount2 = mount.clone();
            mount2.description.push_str(" 'updated'");
            access.set_access_mount(mount_id, Some(mount2), &sql_connection).await.unwrap();
        }
        {
            let (sql_connection, mut access, _, _) = sql::migrate_sqlite_connection(&db_file, &config.access, &config.policies, crate::config::AccessDbInit::Merge).await.unwrap();
            let loaded = access.access_mount(mount_id).cloned().expect("mount should be persisted");
            assert_eq!(loaded.mount_point, mount.mount_point);
            assert_eq!(loaded.description, format!("{} 'updated'", mount.description));
            access.set_access_mount(mount_id, None, &sql_connection).await.unwrap();
        }
        {
            let (_, access, _, _) = sql::migrate_sqlite_connection(&db_file, &config.access, &config.policies, crate::config::AccessDbInit::Merge).await.unwrap();
            assert!(access.access_mount(mount_id).is_none());
        }
        std::fs::remove_dir_all(&db_dir).ok();
    }
}

smol_macros::test! {
    async fn test_access_db_init_seed_async() {
        let db_dir = std::env::temp_dir().join(format!("shvbroker-test-access-db-seed-{}", std::process::id()));
        let db_file = db_dir.join("shvbroker.sqlite");
        std::fs::remove_dir_all(&db_dir).ok();
        let config = BrokerConfig { use_access_db: true, ..Default::default() };
        {
            // first start, empty database is seeded from config
            let (_, access, policies, _) = sql::migrate_sqlite_connection(&db_file, &config.access, &config.policies, crate::config::AccessDbInit::Seed).await.unwrap();
            assert_eq!(access.access_user("admin").unwrap().roles, vec!["su".to_string()]);
            assert_eq!(policies.get().keys().collect::<Vec<_>>(), config.policies.get().keys().collect::<Vec<_>>());
        }
        let mut changed_config = config.clone();
        changed_config.access = crate::config::AccessConfig::new(
            [("admin".to_string(), User { password: Password::Plain("changed".into()), roles: vec!["client".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
             ("newuser".to_string(), User { password: Password::Plain("new".into()), roles: vec!["client".to_string()], deactivated: false, expires: None, deactivated_reason: None })].into(),
            std::collections::BTreeMap::default(),
            std::collections::BTreeMap::default(),
        ).unwrap();
        changed_config.policies = Policies::new(std::collections::BTreeMap::default());
        {
            // seed, database is not empty, its content is used as is
            let (_, access, policies, _) = sql::migrate_sqlite_connection(&db_file, &changed_config.access, &changed_config.policies, crate::config::AccessDbInit::Seed).await.unwrap();
            assert_eq!(access.access_user("admin").unwrap().roles, vec!["su".to_string()]);
            assert!(access.access_user("newuser").is_none());
            assert_eq!(policies.get().keys().collect::<Vec<_>>(), config.policies.get().keys().collect::<Vec<_>>());
        }
        {
            // merge, config wins
            let (_, access, _, _) = sql::migrate_sqlite_connection(&db_file, &changed_config.access, &changed_config.policies, crate::config::AccessDbInit::Merge).await.unwrap();
            assert_eq!(access.access_user("admin").unwrap().roles, vec!["client".to_string()]);
            assert!(access.access_user("newuser").is_some());
        }
        std::fs::remove_dir_all(&db_dir).ok();
    }
}

smol_macros::test! {
    async fn test_new_peer_unknown_device_id_reports_error(ex: Arc<Executor<'_>>) {
        let config = SharedBrokerConfig::new(BrokerConfig::default());
        let access = config.access.clone();
        let (broker_sender, broker_receiver) = unbounded();
        let broker = BrokerImpl::new(config, access, LastLogin::default(), Policies::default(), broker_sender.clone(), None, Arc::new(RwLock::new(LogSpecification::info())), ex.clone());
        let broker_task = ex.clone().spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex));

        let (peer_writer, mut peer_reader) = unbounded::<BrokerToPeerMessage>();
        let (result_sender, result_receiver) = futures::channel::oneshot::channel();
        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id: 4,
            peer_kind: PeerKind::Device {
                user: "test".to_string(),
                device_id: Some("unknown-device-id".to_string()),
                mount_point: None,
            },
            sender: peer_writer,
            result_sender: Some(result_sender),
        }).unwrap();

        let err = result_receiver.await.unwrap().unwrap_err();
        assert_eq!(err, "Cannot find mount point for device ID: 'unknown-device-id'");
        // registration error must not be reported as disconnectbybroker signal
        assert!(peer_reader.try_recv().is_err());

        broker_task.cancel().await;
    }
}

smol_macros::test! {
    async fn test_new_peer_without_roles_is_rejected(ex: Arc<Executor<'_>>) {
        let mut config = BrokerConfig::default();
        let mut users = config.access.users().clone();
        users.insert("roleless".to_string(), User {
            password: Password::Plain("password".to_string()),
            roles: vec![],
            deactivated: false,
            expires: None,
            deactivated_reason: None,
        });
        config.access = AccessConfig::new(users, config.access.roles().clone(), config.access.mounts().clone()).unwrap();

        let config = SharedBrokerConfig::new(config);
        let access = config.access.clone();
        let (broker_sender, broker_receiver) = unbounded();
        let broker = BrokerImpl::new(config, access, LastLogin::default(), Policies::default(), broker_sender.clone(), None, Arc::new(RwLock::new(LogSpecification::info())), ex.clone());
        let broker_task = ex.clone().spawn(crate::brokerimpl::broker_loop(broker, broker_receiver, ex));

        let (peer_writer, mut peer_reader) = unbounded::<BrokerToPeerMessage>();
        let (result_sender, result_receiver) = futures::channel::oneshot::channel();
        broker_sender.unbounded_send(BrokerCommand::NewPeer {
            peer_id: 5,
            peer_kind: PeerKind::Client {
                user: "roleless".to_string(),
            },
            sender: peer_writer,
            result_sender: Some(result_sender),
        }).unwrap();

        assert_eq!(result_receiver.await.unwrap().unwrap_err(), "Unauthorized");
        assert!(peer_reader.try_recv().is_err());

        broker_task.cancel().await;
    }
}

smol_macros::test! {
    async fn test_signal_emission_requires_mount_point_and_prefixes_mounted_paths() {
        let unmounted_peer_id: PeerId = 1;
        let mounted_peer_id: PeerId = 2;
        let subscriber_peer_id: PeerId = 3;
        let subscription = Subscription::new(&SubscriptionParam {
            ri: "**:*".parse().unwrap(),
            ttl: None,
        }).unwrap();
        let (subscriber_sender, mut subscriber_reader) = unbounded();
        let peers = smol::lock::RwLock::new(std::collections::BTreeMap::from([
            (unmounted_peer_id, Peer {
                id: unmounted_peer_id,
                kind: PeerKind::Client {
                    user: "test".to_string(),
                },
                sender: unbounded().0,
                mount_point: None,
                subscribe_api: None,
                subscriptions: vec![],
                forwarded_subscriptions: vec![],
            }),
            (mounted_peer_id, Peer {
                id: mounted_peer_id,
                kind: PeerKind::Device {
                    user: "test".to_string(),
                    device_id: None,
                    mount_point: Some("test/device".to_string()),
                },
                sender: unbounded().0,
                mount_point: Some("test/device".to_string()),
                subscribe_api: None,
                subscriptions: vec![],
                forwarded_subscriptions: vec![],
            }),
            (subscriber_peer_id, Peer {
                id: subscriber_peer_id,
                kind: PeerKind::Client {
                    user: "test".to_string(),
                },
                sender: subscriber_sender,
                mount_point: None,
                subscribe_api: None,
                subscriptions: vec![subscription],
                forwarded_subscriptions: vec![],
            }),
        ]));
        let signal_frame = RpcMessage::new_signal("shv/dev/test", "changed").to_frame().unwrap();

        assert!(BrokerImpl::emit_rpc_signal_frame(&peers, unmounted_peer_id, &signal_frame).await.is_err());
        assert!(subscriber_reader.try_recv().is_err());
        BrokerImpl::emit_rpc_signal_frame(&peers, mounted_peer_id, &signal_frame).await.unwrap();
        match subscriber_reader.try_recv().unwrap() {
            BrokerToPeerMessage::SendFrame(frame) => {
                assert_eq!(frame.shv_path(), Some("test/device/shv/dev/test"));
            }
            message @ BrokerToPeerMessage::DisconnectByBroker { .. } => {
                panic!("unexpected message: {message:?}");
            }
        }
    }
}
