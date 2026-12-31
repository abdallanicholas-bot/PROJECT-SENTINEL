//! What the action framework needs from Windows, so that tests can run every action without changing anything.
use super::*;
use parking_lot::Mutex;
use std::collections::HashMap;

/// What Windows says about a running process right now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcessFacts {
    pub exe: Option<String>,
    /// Seconds since the Unix epoch. Together with the PID this names one process for good.
    pub start_time: u64,
    pub critical: bool,
    pub protected: bool,
    /// Visible windows that can be asked to close.
    pub windows: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskInfo {
    pub path: String,
    pub name: String,
    pub enabled: bool,
    pub author: Option<String>,
    pub exe: Option<String>,
    pub arguments: Option<String>,
    /// Why it counts as a startup task: `At sign-in` or `When Windows starts`.
    pub trigger: String,
    pub last_run: Option<Millis>,
    pub windows: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub name: String,
    /// The readable name where `name` is only a reference to one.
    pub label: Option<String>,
    pub description: Option<String>,
    pub group: Option<String>,
    pub outbound: bool,
    pub block: bool,
    pub enabled: bool,
    pub program: Option<String>,
    pub remote: String,
    pub local_ports: Option<String>,
    pub protocol: String,
    pub profiles: String,
    /// Created by Sentinel.
    pub own: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallState {
    /// Network type and whether the firewall is on for it.
    pub profiles: Vec<(String, bool)>,
    pub rules: Vec<FirewallRule>,
}

pub trait ActionHost: Send + Sync {
    /// Whether Sentinel already runs with administrator rights.
    fn elevated(&self) -> bool;
    /// `None` when there is no such process.
    fn process(&self, pid: u32) -> Result<Option<ProcessFacts>>;
    /// Asks the visible windows to close. Returns how many were asked.
    fn close_windows(&self, pid: u32, start_time: u64) -> Result<usize>;
    fn terminate(&self, pid: u32, start_time: u64) -> Result<()>;
    fn approved(&self, key: Approved, name: &str) -> Result<Option<Vec<u8>>>;
    /// Tasks that start with Windows or at sign-in.
    fn tasks(&self) -> Result<Vec<TaskInfo>>;
    fn firewall(&self) -> Result<FirewallState>;
    /// Whether a service starts by itself. `None` when there is no such service.
    fn service_automatic(&self, name: &str) -> Result<Option<bool>>;
    /// How long a program gets to close, and an uninstaller to finish its last steps.
    fn patience(&self) -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }
    fn winget(&self, w: &Winget) -> Result<String>;
    /// Carries out one privileged operation, asking the user for administrator rights if they are needed.
    fn privileged(&self, op: &Privileged) -> Result<()>;
}

/// Used wherever no real host was provided. It refuses everything.
pub struct NoHost;

fn none<T>() -> Result<T> {
    Err(Error::Unavailable("Changing this computer", "this copy of the core can only observe".into()))
}

impl ActionHost for NoHost {
    fn elevated(&self) -> bool {
        false
    }
    fn process(&self, _: u32) -> Result<Option<ProcessFacts>> {
        none()
    }
    fn close_windows(&self, _: u32, _: u64) -> Result<usize> {
        none()
    }
    fn terminate(&self, _: u32, _: u64) -> Result<()> {
        none()
    }
    fn approved(&self, _: Approved, _: &str) -> Result<Option<Vec<u8>>> {
        none()
    }
    fn tasks(&self) -> Result<Vec<TaskInfo>> {
        none()
    }
    fn firewall(&self) -> Result<FirewallState> {
        none()
    }
    fn service_automatic(&self, _: &str) -> Result<Option<bool>> {
        none()
    }
    fn winget(&self, _: &Winget) -> Result<String> {
        none()
    }
    fn privileged(&self, _: &Privileged) -> Result<()> {
        none()
    }
}

/// A pretend computer for tests. `ignore` makes operations report success without any effect.
#[derive(Default)]
pub struct MockHost(pub Mutex<MockHostState>);

#[derive(Default)]
pub struct MockHostState {
    pub processes: HashMap<u32, ProcessFacts>,
    pub approved: HashMap<String, Vec<u8>>,
    pub tasks: Vec<TaskInfo>,
    pub services: HashMap<String, bool>,
    pub firewall: FirewallState,
    pub winget_text: String,
    pub calls: Vec<String>,
    pub ignore: bool,
    pub decline: bool,
}

impl MockHost {
    fn does(&self, what: String) -> bool {
        let mut s = self.0.lock();
        s.calls.push(what);
        !s.ignore
    }
}

impl ActionHost for MockHost {
    fn elevated(&self) -> bool {
        false
    }
    fn process(&self, pid: u32) -> Result<Option<ProcessFacts>> {
        Ok(self.0.lock().processes.get(&pid).cloned())
    }
    fn close_windows(&self, pid: u32, start_time: u64) -> Result<usize> {
        let n = self.process(pid)?.filter(|p| p.start_time == start_time).ok_or_else(|| Error::NotFound("this process".into()))?.windows;
        if n > 0 && self.does(format!("close {pid}")) {
            self.0.lock().processes.remove(&pid);
        }
        Ok(n)
    }
    fn terminate(&self, pid: u32, start_time: u64) -> Result<()> {
        self.process(pid)?.filter(|p| p.start_time == start_time).ok_or_else(|| Error::NotFound("this process".into()))?;
        if self.does(format!("terminate {pid}")) {
            self.0.lock().processes.remove(&pid);
        }
        Ok(())
    }
    fn approved(&self, key: Approved, name: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().approved.get(&format!("{key:?}|{name}")).cloned())
    }
    fn tasks(&self) -> Result<Vec<TaskInfo>> {
        Ok(self.0.lock().tasks.clone())
    }
    fn service_automatic(&self, name: &str) -> Result<Option<bool>> {
        Ok(self.0.lock().services.get(name).copied())
    }
    fn patience(&self) -> std::time::Duration {
        Default::default()
    }
    fn firewall(&self) -> Result<FirewallState> {
        Ok(self.0.lock().firewall.clone())
    }
    fn winget(&self, w: &Winget) -> Result<String> {
        self.does(winget_args(w)?.join(" "));
        Ok(self.0.lock().winget_text.clone())
    }
    fn privileged(&self, op: &Privileged) -> Result<()> {
        op.validate()?;
        if self.0.lock().decline {
            return Err(Error::Declined);
        }
        if !self.does(format!("privileged {op:?}")) {
            return Ok(());
        }
        let mut s = self.0.lock();
        match op.clone() {
            Privileged::SetApproved { key, name, value } => {
                let k = format!("{key:?}|{name}");
                match value {
                    Some(v) => s.approved.insert(k, from_hex(&v)?),
                    None => s.approved.remove(&k),
                };
            }
            Privileged::SetTask { path, enabled } => s.tasks.iter_mut().filter(|t| t.path == path).for_each(|t| t.enabled = enabled),
            Privileged::SetService { name, automatic } => {
                s.services.insert(name, automatic);
            }
            Privileged::AddRule { rule } => s.firewall.rules.push(FirewallRule {
                name: rule.name,
                group: Some(FIREWALL_GROUP.into()),
                program: rule.program,
                remote: rule.address.unwrap_or_else(|| "*".into()),
                outbound: rule.outbound,
                block: true,
                enabled: true,
                own: true,
                ..Default::default()
            }),
            Privileged::SetRule { name, enabled } => s.firewall.rules.iter_mut().filter(|r| r.name == name).for_each(|r| r.enabled = enabled),
            Privileged::RemoveRule { name } => s.firewall.rules.retain(|r| r.name != name),
        }
        Ok(())
    }
}
