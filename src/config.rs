use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::sync::Arc;
use crate::brokerimpl::ParsedAccessRule;
use crate::sql::{TBL_MOUNTS, TBL_POLICIES, TBL_ROLES, TBL_USERS};
use crate::sql::update_sql;
use log::{error, info};
use serde::{Serialize, Deserialize};
use shvproto::RpcValue;
use shvrpc::client::ClientConfig;
use shvrpc::metamethod::AccessLevel;
use shvrpc::rpc::ShvRI;
use url::Url;

pub type SharedBrokerConfig = Arc<BrokerConfig>;

/// How `access` and `policies` from the config file are applied to the access database on broker start.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum AccessDbInit {
    /// Config file is upserted into the database on every start, config file wins.
    #[default]
    Merge,
    /// Config file only initializes an empty database, after that the database is the source of truth.
    /// Config can still be applied later by `.broker:applyAccessConfigToDatabase`.
    Seed,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BrokerConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub listen: Vec<Listen>,
    #[serde(default)]
    pub use_access_db: bool,
    /// How `access` and `policies` from the config file are applied to the access database on broker start.
    #[serde(default)]
    pub access_db_init: AccessDbInit,
    #[serde(default)]
    pub shv2_compatibility: bool,
    #[serde(default)]
    pub time_broadcast: bool,
    #[serde(default)]
    pub data_directory: Option<String>,
    #[serde(default)]
    pub connections: Vec<BrokerConnectionConfig>,
    #[serde(default)]
    pub access: AccessConfig,
    #[serde(default)]
    pub policies: Policies,
    #[serde(default)]
    pub tunnelling: TunnellingConfig,
    #[serde(default)]
    pub azure: Option<AzureConfig>,
    #[serde(default)]
    pub google_auth: Option<GoogleAuthConfig>,
    #[serde(default = "default_trusted_user_ids_role")]
    pub trusted_user_ids_role: String,
    #[serde(default = "default_deactivate_after_days")]
    pub deactivate_after_days: u32,
}

fn default_deactivate_after_days() -> u32 {
    365
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct AzureConfig {
    // higher mapping is used first
    pub group_mapping: Vec<(String, Vec<String>)>,
    pub client_id: String,
    pub authorize_url: String,
    pub token_url: String,
    pub scopes: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct GoogleAuthConfig {
    // email -> broker role
    // '*' is matching any google user
    pub user_mapping: BTreeMap<String, Vec<String>>,
    pub client_id: String,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct TunnellingConfig {
    #[serde(default)]
    pub enabled:bool,
    #[serde(default)]
    pub tsub_dir: Option<String>,
}

fn default_exported_root_user() -> String {
    "broker".to_string()
}

fn default_trusted_user_ids_role() -> String {
    "trustUserId".to_string()
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ConnectionMountSettings {
    pub exported_shv_root: String,
    pub imported_shv_root: String,
    pub mount_point: String,
    #[serde(default = "default_exported_root_user")]
    pub exported_root_user: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BrokerConnectionConfig {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_peer_verify")]
    pub peer_verify: bool,
    #[serde(default)]
    pub connection_settings: ConnectionMountSettings,
    pub client: ClientConfig,
}

fn default_peer_verify() -> bool {
    true
}

impl Default for BrokerConnectionConfig {
    fn default() -> Self {
        Self {
            name: String::default(),
            enabled: bool::default(),
            peer_verify: default_peer_verify(),
            connection_settings: ConnectionMountSettings::default(),
            client: ClientConfig::default(),
        }
    }
}

type DeviceId = String;

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
#[serde(try_from = "AccessConfigDe")]
pub struct AccessConfig {
    users: BTreeMap<String, User>,
    roles: BTreeMap<String, Role>,
    mounts: BTreeMap<DeviceId, Mount>,
    #[serde(skip)]
    role_access_rules: HashMap<String, Vec<ParsedAccessRule>>,
}

#[derive(Deserialize)]
struct AccessConfigDe {
    users: BTreeMap<String, User>,
    roles: BTreeMap<String, Role>,
    mounts: BTreeMap<DeviceId, Mount>,
}

impl TryFrom<AccessConfigDe> for AccessConfig {
    type Error = shvrpc::Error;

    fn try_from(de: AccessConfigDe) -> Result<Self, Self::Error> {
        AccessConfig::new(de.users, de.roles, de.mounts)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Listen {
    pub url: Url,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct User {
    pub password: Password,
    pub roles: Vec<String>,
    #[serde(default)]
    pub deactivated: bool,
    #[serde(default)]
    pub expires: Option<shvproto::DateTime>,
    #[serde(default)]
    pub deactivated_reason: Option<String>,
}

#[derive(Debug)]
pub struct DisplayUser<'a> {
    pub password: &'static str,
    pub roles: &'a Vec<String>,
    pub deactivated: bool,
    pub expires: Option<shvproto::DateTime>,
    pub deactivated_reason: &'a Option<String>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", DisplayUser {
            password: "<redacted>",
            deactivated_reason: &self.deactivated_reason,
            roles: &self.roles,
            deactivated: self.deactivated,
            expires: self.expires,
        })
    }
}

impl User {
    fn from_v2(user: UserV2) -> Result<Self, String> {
        Ok(Self {
            password: Password::from_v2(user.password)?,
            roles: user.roles,
            deactivated: false,
            expires: None,
            deactivated_reason: None,
        })
    }
}

impl TryFrom<&RpcValue> for User {
    type Error = String;
    fn try_from(value: &RpcValue) -> Result<Self, Self::Error> {

        match shvproto::from_rpcvalue::<User>(value) {
            Ok(user) => { Ok(user) }
            Err(e) => {
                shvproto::from_rpcvalue::<UserV2>(value).map_or_else(|_| Err(e.to_string()), User::from_v2)
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Password {
    Plain(String),
    Sha1(String),
}

impl Password {
    fn from_v2(password: PasswordV2) -> Result<Self, String> {
        let format = password.format.to_lowercase();
        match format.as_str()  {
            "plain" => { Ok(Password::Plain(password.password)) }
            "sha1" => { Ok(Password::Sha1(password.password)) }
            s => { Err(format!("Invalid password format {s}")) }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UserV2 {
    pub password: PasswordV2,
    pub roles: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PasswordV2 {
    format: String,
    password: String,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum ProfileValue {
    String(String),
    Int(i64),
    Bool(bool),
    Map(BTreeMap<String, ProfileValue>),
    List(Vec<ProfileValue>),
    #[default]
    Null,
}

impl ProfileValue {
    pub fn merge(&mut self, other: ProfileValue) {
        match (self, other) {
            (ProfileValue::Map(lhs_map), ProfileValue::Map(rhs_map)) => {
                for (key, rhs_val) in rhs_map {
                    match lhs_map.get_mut(&key) {
                        Some(lhs_val) => lhs_val.merge(rhs_val),
                        None => {
                            lhs_map.insert(key, rhs_val);
                        }
                    }
                }
            }
            (ProfileValue::List(lhs_list), ProfileValue::List(rhs_list)) => {
                lhs_list.extend_from_slice(&rhs_list);
            }
            // Ignore all other cases, values that are merged into self do not override self.
            _ => ()
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Role {
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub access: Vec<AccessRule>,
    #[serde(default)]
    pub profile: Option<ProfileValue>,
}

impl TryFrom<&RpcValue> for Role {
    type Error = String;
    fn try_from(value: &RpcValue) -> Result<Self, Self::Error> {
        shvproto::from_rpcvalue(value).map_err(|e| e.to_string())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AccessRule {
    #[serde(rename = "shvRI")]
    pub shv_ri: ShvRI,
    pub grant: String,
}

impl AccessRule {
    fn try_parse(&self) -> shvrpc::Result<ParsedAccessRule> {
        Ok(ParsedAccessRule {
            glob: self.shv_ri.to_glob()?,
            access: self.grant.clone(),
            access_level: self.grant
                .split(',')
                .find_map(AccessLevel::from_str)
                .ok_or_else(|| format!("Invalid access grant `{}`", self.grant))?,
        })
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Policy {
    // None values are treated as "allow all"
    pub allowed_ip: Option<Vec<ipnet::IpNet>>,

    #[serde(default)]
    pub can_mount_via_device_id: bool,

    // empty vec means "deny all"
    // ["foo/bar"] allows only mounts under "foo/bar" and all subdirectories
    // when device is mounted using device-id, than allowed_mounts are ignored
    #[serde(default)]
    pub allowed_mounts: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Policies(BTreeMap<String, Policy>);

impl Policies {
    pub fn new(map: BTreeMap<String, Policy>) -> Self {
        Self(map)
    }

    pub fn get(&self) -> &BTreeMap<String, Policy> {
        &self.0
    }

    pub fn access_policy(&self, role: &str) -> Option<&Policy> {
        self.0.get(role)
    }

    pub async fn set_policy(&mut self, role: &str, policy: Option<Policy>, sql_connection: &async_sqlite::Client) -> shvrpc::Result<RpcValue> {
        let sqlop = if let Some(policy) = &policy {
            let json = serde_json::to_string(&policy).unwrap_or_else(|e| {
                error!("Generate SQL entry error: {e}");
                "".to_string()
            });
            if self.0.contains_key(role) {
                UpdateSqlOperation::Update {table: TBL_POLICIES, id: role, json }
            } else {
                UpdateSqlOperation::Insert {table: TBL_POLICIES, id: role, json }
            }
        } else {
            UpdateSqlOperation::Delete {table: TBL_POLICIES, id: role }
        };

        let res = update_sql(vec![sqlop], sql_connection).await?;

        if let Some(policy) = policy {
            self.0.insert(role.to_string(), policy);
        } else {
            self.0.remove(role);
        }

        Ok(res)
    }
}

pub(crate) async fn upsert_config(dest_access: &mut AccessConfig, source_access: &AccessConfig, dest_policies: &mut Policies, source_policies: &Policies, sql_connection: &async_sqlite::Client) -> shvrpc::Result<RpcValue>{
    for (user_id, user) in source_access.users() {
        dest_access.set_access_user(user_id, Some(user.clone()), sql_connection).await?;
    }

    for (role_name, role) in source_access.roles() {
        dest_access.set_access_role(role_name, Some(role.clone()), sql_connection).await?;
    }

    for (mount_id, mount) in source_access.mounts() {
        dest_access.set_access_mount(mount_id, Some(mount.clone()), sql_connection).await?;
    }

    for (role_name, policy) in source_policies.get() {
        dest_policies.set_policy(role_name, Some(policy.clone()), sql_connection).await?;
    }

    Ok(true.into())
}

impl Default for Policies {
    fn default() -> Self {
        Self(BTreeMap::from([
            ("device".into(), Policy {
                allowed_ip: None,
                can_mount_via_device_id: true,
                allowed_mounts: Vec::default(),
            }),
            ("client".into(), Policy {
                allowed_ip: None,
                can_mount_via_device_id: false,
                allowed_mounts: ["test".to_string()].into(),
            }),
            ("su".into(), Policy {
                allowed_ip: None,
                can_mount_via_device_id: true,
                allowed_mounts: ["test".to_string()].into(),
            }),
        ]))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Mount {
    #[serde(rename = "mountPoint")]
    pub mount_point: String,
    #[serde(default)]
    pub description: String,
}

impl TryFrom<&RpcValue> for Mount {
    type Error = String;
    fn try_from(value: &RpcValue) -> Result<Self, Self::Error> {
        shvproto::from_rpcvalue(value).map_err(|e| e.to_string())
    }
}

pub(crate) enum UpdateSqlOperation<'a> {
    Insert { table: &'a str, id: &'a str, json: String },
    Update { table: &'a str, id: &'a str, json: String },
    Delete { table: &'a str, id: &'a str },
}

impl AccessConfig {
    pub fn new(
        users: BTreeMap<String, User>,
        roles: BTreeMap<String, Role>,
        mounts: BTreeMap<DeviceId, Mount>,
    ) -> shvrpc::Result<Self> {
        let role_access_rules = parse_config_roles(&roles)?;
        Ok(AccessConfig {
            users,
            roles,
            mounts,
            role_access_rules,
        })
    }

    pub fn from_file(file_name: &str) -> shvrpc::Result<Self> {
        let content = fs::read_to_string(file_name)?;
        Ok(serde_yaml::from_str(&content)?)
    }

    pub(crate) fn users(&self) -> &BTreeMap<String, User> {
        &self.users
    }

    pub(crate) fn access_user(&self, id: &str) -> Option<&crate::config::User> {
        self.users.get(id)
    }

    pub(crate) async fn set_access_user(&mut self, id: &str, user: Option<crate::config::User>, sql_connection: &async_sqlite::Client) -> shvrpc::Result<RpcValue> {
        let sqlop = if let Some(user) = &user {
            let json = serde_json::to_string(&user).unwrap_or_else(|e| {
                error!("Generate SQL self.ent error: {e}");
                "".to_string()
            });
            if self.users.contains_key(id) {
                vec![UpdateSqlOperation::Update { table: TBL_USERS,  id, json }]
            } else {
                vec![UpdateSqlOperation::Insert { table: TBL_USERS, id, json }]
            }
        } else {
            vec![UpdateSqlOperation::Delete { table: TBL_USERS, id }]
        };

        let res = update_sql(sqlop, sql_connection).await?;

        if let Some(user) = user {
            info!(target: "Access", "set_access_user: '{id}' -> {user:?}");
            self.users.insert(id.to_string(), user);
        } else {
            info!(target: "Access", "set_access_user: '{id}' -> removed");
            self.users.remove(id);
        }

        Ok(res)
    }

    pub(crate) fn mounts(&self) -> &BTreeMap<String, Mount> {
        &self.mounts
    }

    pub(crate) fn access_mount(&self, id: &str) -> Option<&crate::config::Mount> {
        self.mounts.get(id)
    }

    pub(crate) async fn set_access_mount(&mut self, id: &str, mount: Option<crate::config::Mount>, sql_connection: &async_sqlite::Client) -> shvrpc::Result<RpcValue> {
        let sqlop = if let Some(mount) = &mount {
            let json = serde_json::to_string(&mount).unwrap_or_else(|e| {
                error!("Generate SQL self.ent error: {e}");
                "".to_string()
            });
            if self.mounts.contains_key(id) {
                UpdateSqlOperation::Update {table: TBL_MOUNTS, id, json }
            } else {
                UpdateSqlOperation::Insert {table: TBL_MOUNTS, id, json }
            }
        } else {
            UpdateSqlOperation::Delete {table: TBL_MOUNTS, id }
        };

        let res = update_sql(vec![sqlop], sql_connection).await?;

        if let Some(mount) = mount {
            info!(target: "Access", "set_access_mount: '{id}' -> {mount:?}");
            self.mounts.insert(id.to_string(), mount);
        } else {
            info!(target: "Access", "set_access_mount: '{id}' -> removed");
            self.mounts.remove(id);
        }


        Ok(res)
    }

    pub fn roles(&self) -> &BTreeMap<String, Role> {
        &self.roles
    }

    pub(crate) fn access_role(&self, id: &str) -> Option<&crate::config::Role> {
        self.roles.get(id)
    }

    pub(crate) fn role_access_rules(&self) -> &HashMap<String, Vec<ParsedAccessRule>> {
        &self.role_access_rules
    }

    pub(crate) fn flatten_roles(&self, roles: &[String]) -> Vec<String> {
        let mut queue: VecDeque<String> = VecDeque::new();
        fn enqueue(queue: &mut VecDeque<String>, role: &str) {
            let role = role.to_string();
            if !queue.contains(&role) {
                queue.push_back(role);
            }
        }
        for role in roles.iter() {
            enqueue(&mut queue, role);
        }
        let mut flatten_roles = Vec::new();
        while let Some(role_name) = queue.pop_front() {
            if let Some(role) = self.roles.get(&role_name) {
                for role in role.roles.iter() {
                    enqueue(&mut queue, role);
                }
            }
            flatten_roles.push(role_name);
        }

        flatten_roles
    }

    pub(crate) async fn set_access_role(&mut self, role_name: &str, role: Option<Role>, sql_connection: &async_sqlite::Client) -> shvrpc::Result<RpcValue> {
        let sqlop = if let Some(role) = &role {
            let json = serde_json::to_string(&role).expect("JSON should be generated");
            if self.roles.contains_key(role_name) {
                UpdateSqlOperation::Update { table: TBL_ROLES, id: role_name, json }
            } else {
                UpdateSqlOperation::Insert { table: TBL_ROLES, id: role_name, json }
            }
        } else {
            UpdateSqlOperation::Delete { table: TBL_ROLES, id: role_name }
        };

        let res = update_sql(vec![sqlop], sql_connection).await?;

        if let Some(role) = role {
            let parsed_access_rules = parse_role_access_rules(&role)?;
            info!(target: "Access", "set_access_role: '{role_name}' -> {role:?}");
            self.roles.insert(role_name.to_string(), role);
            self.role_access_rules.insert(role_name.to_string(), parsed_access_rules);
        } else {
            info!(target: "Access", "set_access_role: '{role_name}' -> removed");
            self.roles.remove(role_name);
            self.role_access_rules.remove(role_name);
        }

        Ok(res)
    }
}

pub(crate) fn parse_role_access_rules(role: &Role) -> shvrpc::Result<Vec<ParsedAccessRule>> {
    role.access
        .iter()
        .map(AccessRule::try_parse)
        .collect::<Result<Vec<_>,_>>()
}

fn parse_config_roles(roles: &BTreeMap<String, Role>) -> shvrpc::Result<HashMap<String, Vec<ParsedAccessRule>>> {
    roles.
        iter()
        .map(|(name, role)| {
            parse_role_access_rules(role).map(|rules| (name.clone(), rules))
        })
        .collect()
}


impl BrokerConfig {
    pub fn from_file(file_name: &str) -> shvrpc::Result<Self> {
        let content = fs::read_to_string(file_name)?;
        Ok(serde_yaml::from_str(&content)?)
    }
}

impl Default for BrokerConfig {
    fn default() -> Self {
        let child_tcp_broker_config = BrokerConnectionConfig {
            name: "TCP-to-child-broker".to_string(),
            connection_settings: ConnectionMountSettings { exported_shv_root: "".to_string(), imported_shv_root: "".to_string(), mount_point: "".to_string(), exported_root_user: "broker".to_string() },
            ..BrokerConnectionConfig::default()
        };
        let child_serial_broker_config = BrokerConnectionConfig {
            name: "serial-to-child-broker".to_string(),
            enabled: false,
            peer_verify: true,
            connection_settings: ConnectionMountSettings { exported_shv_root: "".to_string(), imported_shv_root: "".to_string(), mount_point: "test/serial-brc".to_string(), exported_root_user: "broker".to_string() },
            client: ClientConfig {
                url: Url::parse("serial:/dev/ttyACM0?user=test").expect("Serial default URL must be valid"),
                ..ClientConfig::default()
            },
        };
        let child_can_broker_config = BrokerConnectionConfig {
            name: "CAN-to-child-broker".to_string(),
            enabled: false,
            peer_verify: true,
            connection_settings: ConnectionMountSettings { exported_shv_root: "".to_string(), imported_shv_root: "".to_string(), mount_point: "test/serial-brc".to_string(), exported_root_user: "broker".to_string() },
            client: ClientConfig {
                url: Url::parse("can:vcan0?local_address=1&peer_address=2&user=test").expect("CAN default URL must be valid"),
                ..ClientConfig::default()
            },
        };
        Self {
            name: Some("foo".into()),
            listen: vec![Listen { url: Url::parse("tcp://localhost:3755").expect("TCP default URL should be valid") }],
            use_access_db: false,
            access_db_init: AccessDbInit::default(),
            shv2_compatibility: false,
            time_broadcast: false,
            data_directory: None,
            deactivate_after_days: 365,
            connections: vec![
                BrokerConnectionConfig {
                    name: "TCP-to-parent-broker".to_string(),
                    ..BrokerConnectionConfig::default()
                },
                child_tcp_broker_config,
                child_serial_broker_config,
                child_can_broker_config,
            ],
            access: AccessConfig::new(
                BTreeMap::from([
                    ("admin".to_string(), User { password: Password::Plain("admin".into()), roles: vec!["su".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                    ("broker".to_string(), User { password: Password::Plain("broker".into()), roles: vec!["su".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                    ("user".to_string(), User { password: Password::Plain("user".into()), roles: vec!["client".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                    ("test".to_string(), User { password: Password::Plain("test".into()), roles: vec!["tester".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                    ("viewer".to_string(), User { password: Password::Plain("viewer".into()), roles: ["subscribe", "browse"].iter().map(ToString::to_string).collect(), deactivated: false, expires: None, deactivated_reason: None }),
                    ("child-broker".to_string(), User { password: Password::Plain("child-broker".into()), roles: vec!["child-broker".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                    ("tester".to_string(), User { password: Password::Sha1("ab4d8d2a5f480a137067da17100271cd176607a1".into()), roles: vec!["tester".to_string()], deactivated: false, expires: None, deactivated_reason: None }),
                ]),
                BTreeMap::from([
                    ("su".to_string(), Role {
                        roles: vec![],
                        access: vec![
                            AccessRule { shv_ri: "**:*".parse().expect("RI must be valid"), grant: "su,dot_local".to_string() },
                        ],
                        profile: None,
                    }),
                    ("client".to_string(), Role {
                        roles: vec!["ping".to_string(), "subscribe".to_string(), "browse".to_string()],
                        access: vec![
                            AccessRule { shv_ri: ".broker/currentClient:*".parse().expect("RI must be valid"), grant: "wr".to_string() },
                        ],
                        profile: None,
                    }),
                    ("device".to_string(), Role {
                        roles: vec!["client".to_string()],
                        access: vec![],
                        profile: None,
                    }),
                    ("child-broker".to_string(), Role {
                        roles: vec!["device".to_string()],
                        access: vec![],
                        profile: None,
                    }),
                    ("trustUserId".to_string(), Role {
                        roles: vec![],
                        access: vec![],
                        profile: None,
                    }),
                    ("tester".to_string(), Role {
                        roles: vec!["client".to_string()],
                        access: vec![
                            AccessRule { shv_ri: ".app/tunnel:create".parse().expect("RI must be valid"), grant: "wr".to_string() },
                            AccessRule { shv_ri: ".app/tunnel:ls".parse().expect("RI must be valid"), grant: "su".to_string() },
                            AccessRule { shv_ri: ".app/tunnel:dir".parse().expect("RI must be valid"), grant: "su".to_string() },
                            AccessRule { shv_ri: "test/**:*".parse().expect("RI must be valid"), grant: "cfg".to_string() },
                        ],
                        profile: None,
                    }),
                    ("ping".to_string(), Role {
                        roles: vec![],
                        access: vec![
                            AccessRule { shv_ri: ".app:ping".parse().expect("RI must be valid"), grant: "wr".to_string() },
                        ],
                        profile: None,
                    }),
                    ("subscribe".to_string(), Role {
                        roles: vec![],
                        access: vec![
                            AccessRule { shv_ri: ".broker/currentClient:subscribe".parse().expect("RI must be valid"), grant: "wr".to_string() },
                            AccessRule { shv_ri: ".broker/currentClient:unsubscribe".parse().expect("RI must be valid"), grant: "wr".to_string() },
                        ],
                        profile: None,
                    }),
                    ("browse".to_string(), Role {
                        roles: vec![],
                        access: vec![
                            AccessRule { shv_ri: "**:*".parse().expect("RI must be valid"), grant: "bws".to_string() },
                        ],
                        profile: None,
                    }),
                ]),
                BTreeMap::from([
                    ("test-device".into(), Mount{ mount_point: "test/device".to_string(), description: "Testing device mount-point".to_string() }),
                    ("test-child-broker".into(), Mount{ mount_point: "test/child-broker".to_string(), description: "Testing child broker mount-point".to_string() }),
                ]),
            ).expect("Default broker config contains invalid access rules"),
            policies: Policies::default(),
            tunnelling: TunnellingConfig::default(),
            azure: None,
            google_auth: None,
            trusted_user_ids_role: default_exported_root_user(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_connection_peer_verify_defaults_to_true() {
        let mut value = serde_yaml::to_value(BrokerConnectionConfig::default()).expect("Broker connection config should serialize");
        value.as_mapping_mut().expect("Broker connection config should serialize as a mapping")
            .remove(serde_yaml::Value::String("peer_verify".to_string()));

        let config: BrokerConnectionConfig = serde_yaml::from_value(value).expect("Broker connection config should deserialize");

        assert!(config.peer_verify);
    }

    #[test]
    fn broker_connection_peer_verify_can_be_disabled() {
        let config = BrokerConnectionConfig {
            peer_verify: false,
            ..BrokerConnectionConfig::default()
        };
        let value = serde_yaml::to_value(config).expect("Broker connection config should serialize");
        let config: BrokerConnectionConfig = serde_yaml::from_value(value).expect("Broker connection config should deserialize");

        assert!(!config.peer_verify);
    }

    mod profile_value {
        use super::super::*;

        fn map(entries: impl IntoIterator<Item = (&'static str, ProfileValue)>) -> ProfileValue {
            ProfileValue::Map(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        }

        #[test]
        fn merge_simple() {
            let mut a = ProfileValue::Int(10);
            a.merge(ProfileValue::Int(20));
            assert_eq!(a, ProfileValue::Int(10));
        }

        #[test]
        fn merge_null_does_not_replace() {
            let mut a = ProfileValue::String("Hello".into());
            a.merge(ProfileValue::Null);
            assert_eq!(a, ProfileValue::String("Hello".into()));
        }

        #[test]
        fn merge_map_adds_new_keys() {
            let mut a = map([
                ("name", ProfileValue::String("Alice".into())),
            ]);

            let b = map([
                ("age", ProfileValue::Int(30)),
            ]);

            a.merge(b);

            assert_eq!(
                a,
                map([
                    ("name", ProfileValue::String("Alice".into())),
                    ("age", ProfileValue::Int(30)),
                ])
            );
        }

        #[test]
        fn merge_map_does_not_replace_non_map_values() {
            let mut a = map([
                ("name", ProfileValue::String("Alice".into())),
            ]);

            let b = map([
                ("name", ProfileValue::String("Bob".into())),
            ]);

            a.merge(b);

            assert_eq!(
                a,
                map([("name", ProfileValue::String("Alice".into()))])
            );
        }

        #[test]
        fn merge_map_merges_recursively() {
            let mut a = map([
                ("settings", map([
                                 ("dark_mode", ProfileValue::Bool(false)),
                                 ("volume", ProfileValue::Int(5)),
                ])),
            ]);

            let b = map([
                ("settings", map([
                                 ("volume", ProfileValue::Int(10)),
                                 ("notifications", ProfileValue::Bool(true)),
                ])),
            ]);

            a.merge(b);

            assert_eq!(
                a,
                map([(
                        "settings",
                        map([
                            ("dark_mode", ProfileValue::Bool(false)),
                            ("volume", ProfileValue::Int(5)),
                            ("notifications", ProfileValue::Bool(true)),
                        ])
                )])
            );
        }

        #[test]
        fn merge_non_map_not_replaced_by_map() {
            let mut a = ProfileValue::Int(5);
            let b = map([("key", ProfileValue::Bool(true))]);
            a.merge(b);
            assert_eq!(a, ProfileValue::Int(5));
        }

        #[test]
        fn merge_map_with_null_value() {
            let mut a = map([
                ("theme", ProfileValue::String("light".into())),
            ]);

            let b = map([
                ("theme", ProfileValue::Null),
            ]);

            a.merge(b);

            assert_eq!(
                a,
                map([("theme", ProfileValue::String("light".into()))])
            );
        }

        #[test]
        fn merge_list_concats() {
            let mut a = ProfileValue::List(vec![ProfileValue::Int(1)]);
            let b = ProfileValue::List(vec![ProfileValue::Int(2), ProfileValue::Int(3)]);
            a.merge(b);
            assert_eq!(a, ProfileValue::List(vec![ProfileValue::Int(1), ProfileValue::Int(2), ProfileValue::Int(3)]));
        }

        #[test]
        fn merge_null_into_null_remains_null() {
            let mut a = ProfileValue::Null;
            a.merge(ProfileValue::Null);
            assert_eq!(a, ProfileValue::Null);
        }
    }
}
