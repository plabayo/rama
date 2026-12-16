use super::*;

#[derive(Debug)]
pub(crate) struct MockUdpAssociator {
    reply: MockReply,
}

#[derive(Debug)]
enum MockReply {
    Success { local_addr: HostWithPort },
    Error(ReplyKind),
}

impl MockUdpAssociator {
    pub(crate) fn new(local_addr: HostWithPort) -> Self {
        Self {
            reply: MockReply::Success { local_addr },
        }
    }
    pub(crate) fn new_err(reply: ReplyKind) -> Self {
        Self {
            reply: MockReply::Error(reply),
        }
    }
}

impl<S> Socks5UdpAssociatorSeal<S> for MockUdpAssociator
where
    S: Io + Unpin,
{
    async fn accept_udp_associate(
        &self,
        mut stream: S,
        _destination: HostWithPort,
    ) -> Result<(), Error> {
        match &self.reply {
            MockReply::Success { local_addr } => {
                Reply::new(local_addr.clone())
                    .write_to(&mut stream)
                    .await
                    .map_err(Error::io)?;
                Ok(())
            }
            MockReply::Error(reply_kind) => {
                Reply::error_reply(*reply_kind)
                    .write_to(&mut stream)
                    .await
                    .map_err(Error::io)?;
                Err(Error::aborted("mock abort").with_context(*reply_kind))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::{ServiceInput, extensions::Extensions};
    use std::io;

    #[tokio::test]
    async fn the_reply_advertises_the_configured_address_over_the_bound_one() {
        let advertised = SocketAddress::local_ipv4(5353);
        let (mut client, server) = tokio::io::duplex(64);
        let relay = UdpRelay::new(DefaultUdpBinder).with_reply_address(advertised);

        let accept =
            relay.accept_udp_associate(ServiceInput::new(server), HostWithPort::default_ipv4(0));
        let mut accept = std::pin::pin!(accept);
        // The relay keeps running after a successful reply, so stop polling it once it replied.
        let reply = tokio::select! {
            result = &mut accept => panic!("the relay ended before it replied: {result:?}"),
            reply = Reply::read_from(&mut client) => reply.unwrap(),
        };
        assert_eq!(reply.reply, ReplyKind::Succeeded);
        assert_eq!(reply.bind_address, advertised.into());
    }

    #[tokio::test]
    async fn a_refused_egress_replies_with_the_reply_its_error_maps_to() {
        struct Refusing;

        impl UdpEgressFactory for Refusing {
            type Egress = DirectDatagramEgress;

            async fn create_egress(&self, _: &Extensions) -> Result<Self::Egress, BoxError> {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "this client may not reach any destination",
                )
                .into())
            }
        }

        let (mut client, server) = tokio::io::duplex(64);
        let relay = UdpRelay::new(DefaultUdpBinder).with_egress(Refusing);

        let (result, reply) = tokio::join!(
            relay.accept_udp_associate(ServiceInput::new(server), HostWithPort::default_ipv4(0),),
            Reply::read_from(&mut client),
        );

        assert!(result.is_err(), "a refused egress ends the association");
        assert_eq!(reply.unwrap().reply, ReplyKind::ConnectionNotAllowed);
    }
}
