#[cxx::bridge(namespace = "portdog")]
pub mod ffi {
    struct SocketRecord {
        protocol: String,
        family: String,
        local: String,
        remote: String,
        state: String,
        pid: u32,
        process: String,
        executable: String,
        owner_count: u32,
    }

    struct Snapshot {
        sockets: Vec<SocketRecord>,
        error: String,
    }

    unsafe extern "C++" {
        include!("portdog/collector.hpp");

        fn collect_sockets() -> Snapshot;
    }
}

#[derive(Clone, Debug)]
pub struct Socket {
    pub protocol: String,
    pub family: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub executable: String,
    pub owner_count: u32,
}

#[derive(Debug)]
pub struct SocketSnapshot {
    pub sockets: Vec<Socket>,
    pub error: Option<String>,
}

pub fn collect() -> SocketSnapshot {
    let snapshot = ffi::collect_sockets();
    SocketSnapshot {
        sockets: snapshot
            .sockets
            .into_iter()
            .map(|socket| Socket {
                protocol: socket.protocol.to_string(),
                family: socket.family.to_string(),
                local: socket.local.to_string(),
                remote: socket.remote.to_string(),
                state: socket.state.to_string(),
                pid: socket.pid,
                process: socket.process.to_string(),
                executable: socket.executable.to_string(),
                owner_count: socket.owner_count,
            })
            .collect(),
        error: match snapshot.error.to_string() {
            message if message.is_empty() => None,
            message => Some(message),
        },
    }
}
