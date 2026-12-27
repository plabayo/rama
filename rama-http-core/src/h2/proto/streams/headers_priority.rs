//! Request HEADERS signaling only. These weights never enter the send queues.

use std::{cmp::Reverse, collections::BTreeSet};

use rama_http_types::proto::h2::{
    ext::{HeadersDependency, HeadersPriority, ObservedDependency, ReceivedHeadersPriority},
    frame::{Headers, StreamDependency, StreamId},
};

use super::Stream;

#[derive(Debug, Clone, Copy)]
pub(super) enum PriorityState {
    Pending(HeadersPriority),
    Active(u8),
}

#[derive(Debug)]
pub(super) struct HeadersPriorities {
    locally_disabled: bool,
    peer_disabled: bool,
    recording: bool,
    opt_out_acked: bool,
    reprioritized: bool,
    // No heap allocation until the first tracked priority. A single ordered
    // index avoids scanning all streams and supports arbitrary close order.
    live: BTreeSet<(u8, Reverse<StreamId>)>,
}

impl HeadersPriorities {
    pub(super) fn new(disabled: bool, recording: bool) -> Self {
        Self {
            locally_disabled: disabled,
            peer_disabled: false,
            recording,
            opt_out_acked: false,
            reprioritized: false,
            live: BTreeSet::new(),
        }
    }

    pub(super) fn peer_disabled(&mut self) {
        self.peer_disabled = true;
    }

    pub(super) fn acknowledge_opt_out(&mut self) {
        self.opt_out_acked = true;
    }

    // A standalone PRIORITY can move streams between weights or reorder
    // siblings. Stop inferring dependencies on this connection.
    pub(super) fn reprioritized(&mut self) {
        if self.recording {
            self.reprioritized = true;
            self.live.clear();
        }
    }

    // Initial request HEADERS arrive and leave in ascending ID order.
    fn parent(&self, weight: u8) -> StreamId {
        self.live
            .range((weight, Reverse(StreamId::MAX))..)
            .next()
            .map_or(StreamId::ZERO, |(_, Reverse(id))| *id)
    }

    fn track(&mut self, stream: &mut Stream, weight: u8) {
        self.live.insert((weight, Reverse(stream.id)));
        stream.headers_priority = Some(PriorityState::Active(weight));
    }

    /// Observe at frame receipt, before application tasks can close parents.
    pub(super) fn observe(
        &mut self,
        stream: &mut Stream,
        next_expected: StreamId,
        priority: Option<StreamDependency>,
    ) -> Option<ReceivedHeadersPriority> {
        if !self.recording {
            return None;
        }
        let Some(dep) = priority else {
            return Some(if self.opt_out_acked {
                ReceivedHeadersPriority::OmittedAfterOptOut
            } else {
                ReceivedHeadersPriority::Omitted
            });
        };
        let dependency = if self.reprioritized {
            ObservedDependency::Unresolved
        } else {
            let candidate = self.parent(dep.weight);
            self.track(stream, dep.weight);
            if dep.dependency_id.is_zero() {
                if candidate.is_zero() {
                    ObservedDependency::Unresolved
                } else {
                    ObservedDependency::Root
                }
            } else if dep.dependency_id == candidate {
                ObservedDependency::ByWeight
            } else if dep.dependency_id >= next_expected || !dep.dependency_id.is_client_initiated()
            {
                ObservedDependency::Other
            } else {
                // We can finish a response before the peer reads it. It may
                // still name that stream, even with other candidates open.
                ObservedDependency::Unresolved
            }
        };
        Some(ReceivedHeadersPriority::Signaled {
            weight: dep.weight,
            exclusive: dep.is_exclusive,
            dependency,
            after_opt_out: self.opt_out_acked,
        })
    }

    /// Called only as HEADERS leave the queue, under the connection lock.
    /// Pending streams are invisible and trailers cannot insert twice.
    pub(super) fn prepare(&mut self, stream: &mut Stream, frame: &mut Headers) {
        let Some(PriorityState::Pending(priority)) = stream.headers_priority else {
            return;
        };
        stream.headers_priority = None;
        if (self.locally_disabled && !priority.send_when_locally_disabled)
            || (self.peer_disabled && !priority.send_when_peer_disabled)
        {
            return;
        }
        let weight = priority.weight;
        let parent = match priority.dependency {
            HeadersDependency::Root => StreamId::ZERO,
            HeadersDependency::ByWeight => {
                let parent = self.parent(weight);
                self.track(stream, weight);
                parent
            }
        };
        frame.set_stream_dependency(Some(StreamDependency::new(
            parent,
            weight,
            priority.exclusive,
        )));
    }

    pub(super) fn retire(&mut self, stream: &mut Stream) {
        // A reset while pending can still send HEADERS followed by RST_STREAM.
        // Keep its prefix until prepare(), but never leave a live parent.
        if let Some(PriorityState::Active(weight)) = stream.headers_priority {
            stream.headers_priority = None;
            self.live.remove(&(weight, Reverse(stream.id)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ObservedDependency::*;
    use rama_core::extensions::Extensions;

    fn stream(id: u32) -> Stream {
        Stream::try_new(id.into(), 65535, 65535, &Extensions::new()).unwrap()
    }

    fn observe(
        state: &mut HeadersPriorities,
        stream: &mut Stream,
        previous: u32,
        parent: u32,
    ) -> ObservedDependency {
        let signal = StreamDependency::new(parent.into(), 219, true);
        let Some(ReceivedHeadersPriority::Signaled { dependency, .. }) =
            state.observe(stream, (previous + 2).into(), Some(signal))
        else {
            panic!("missing priority observation")
        };
        dependency
    }

    #[test]
    fn only_a_live_candidate_distinguishes_the_two_strategies() {
        let mut state = HeadersPriorities::new(false, true);
        let mut first = stream(1);
        let mut second = stream(3);
        assert_eq!(observe(&mut state, &mut first, 0, 0), Unresolved);
        assert_eq!(observe(&mut state, &mut second, 1, 1), ByWeight);
        state.retire(&mut second);
        // A client may not have read the last response yet. The remaining
        // live stream does not make this evidence of another strategy.
        assert_eq!(observe(&mut state, &mut stream(5), 3, 3), Unresolved);
        assert_eq!(observe(&mut state, &mut stream(7), 5, 0), Root);
        assert_eq!(observe(&mut state, &mut stream(15), 7, 11), Other);
        state.reprioritized();
        assert_eq!(observe(&mut state, &mut stream(17), 15, 0), Unresolved);
        assert_eq!(observe(&mut state, &mut stream(19), 17, 15), Unresolved);
        assert!(state.live.is_empty());
    }

    #[test]
    fn observation_is_opt_in_and_opt_out_requires_ack() {
        let mut state = HeadersPriorities::new(true, false);
        let signal = Some(StreamDependency::new(StreamId::ZERO, 255, true));
        assert_eq!(
            state.observe(&mut stream(1), StreamId::ZERO, signal.clone()),
            None
        );
        assert!(state.live.is_empty());
        let mut state = HeadersPriorities::new(true, true);
        assert!(matches!(
            state.observe(&mut stream(1), StreamId::ZERO, signal.clone()),
            Some(ReceivedHeadersPriority::Signaled {
                after_opt_out: false,
                ..
            })
        ));
        state.acknowledge_opt_out();
        assert!(matches!(
            state.observe(&mut stream(3), 1.into(), signal),
            Some(ReceivedHeadersPriority::Signaled {
                after_opt_out: true,
                ..
            })
        ));
        assert_eq!(
            state.observe(&mut stream(5), 3.into(), None),
            Some(ReceivedHeadersPriority::OmittedAfterOptOut)
        );
    }
}
