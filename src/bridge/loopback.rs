use super::{BridgeError, ForwardReceipt};
use crate::ports::PortId;
use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::time::Duration;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoopbackDelivery {
    pub port: PortId,
    pub sent: usize,
    pub received: Vec<u8>,
}

pub fn deliver_over_loopback(
    receipt: &ForwardReceipt,
) -> Result<Vec<LoopbackDelivery>, BridgeError> {
    let mut receivers = BTreeMap::new();
    for output in &receipt.outputs {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| BridgeError::Io(e.to_string()))?;
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        receivers.insert(output.port, socket);
    }
    let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| BridgeError::Io(e.to_string()))?;
    let mut deliveries = Vec::new();
    for output in &receipt.outputs {
        let receiver = receivers.get(&output.port).expect("receiver exists");
        let address = receiver
            .local_addr()
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let sent = sender
            .send_to(&output.bytes, address)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let mut buffer = vec![0u8; 2048];
        let (size, _) = receiver
            .recv_from(&mut buffer)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        buffer.truncate(size);
        if buffer != output.bytes {
            return Err(BridgeError::Io(format!(
                "loopback bytes differ on port {}",
                output.port
            )));
        }
        deliveries.push(LoopbackDelivery {
            port: output.port,
            sent,
            received: buffer,
        });
    }
    Ok(deliveries)
}
