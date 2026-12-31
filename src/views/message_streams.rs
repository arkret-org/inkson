//! UI bridge for transient `ak.message.stream` generation previews.

use glory::{Cage, Scope};

#[derive(Clone, Copy)]
pub struct MessageStreamHub {
    projection: Cage<garth::MessageStreamProjection>,
    admitted: Cage<Vec<crate::runtime::projection::AdmittedSignal>>,
}

impl MessageStreamHub {
    pub fn new(scope: &Scope) -> Self {
        Self {
            projection: scope.cage(garth::MessageStreamProjection::new()),
            admitted: scope.cage(Vec::new()),
        }
    }

    pub fn reset(&self) {
        self.projection
            .revise(|projection| *projection = garth::MessageStreamProjection::new());
        self.admitted.revise(Vec::clear);
    }

    /// Applies a frame only after the receiver has admitted the Signal
    /// (envelope, producer proof, AEAD, sequence) and the sink has authorized
    /// both `ak.message.stream.send` and `ak.message.create` for the verified
    /// sender in this scope.
    pub fn apply_admitted(
        &mut self,
        signal: &crate::runtime::projection::AdmittedSignal,
        observed_at: arkret_canonical::Timestamp,
    ) -> garth::Result<garth::MessageStreamApplyOutcome> {
        let outcome = self.projection.revise(|projection| projection.apply_plaintext(
            &signal.domain,
            &signal.payload,
            &|_: &garth::SignalSequenceDomain, _: &arkret_models_collaboration::signal_message_stream::MessageStreamFrame| {
                crate::signal_receive_engine::preview_authorized(signal, observed_at)
            },
            observed_at,
        ))?;
        if matches!(
            outcome,
            garth::MessageStreamApplyOutcome::Activated | garth::MessageStreamApplyOutcome::Updated
        ) {
            self.admitted.revise(|retained| {
                retained.retain(|old| !same_preview(old, signal));
                retained.push(signal.clone());
            });
        }
        self.prune_admitted();
        Ok(outcome)
    }

    fn prune_admitted(&mut self) {
        self.projection.with_untracked(|projection| {
            let keep = |signal: &crate::runtime::projection::AdmittedSignal| {
                projection
                    .previews()
                    .any(|preview| signal_matches_preview(signal, preview))
            };
            if self
                .admitted
                .with_untracked(|admitted| admitted.iter().any(|signal| !keep(signal)))
            {
                self.admitted.revise(|admitted| admitted.retain(keep));
            }
        });
    }

    pub fn retained(&self) -> Vec<crate::runtime::projection::AdmittedSignal> {
        self.admitted.get()
    }

    pub fn retain_eligible(&mut self, eligible: &[crate::runtime::projection::AdmittedSignal]) {
        self.projection.revise(|projection| {
            projection.retain_previews(|preview| {
                eligible
                    .iter()
                    .any(|signal| signal_matches_preview(signal, preview))
            })
        });
        self.prune_admitted();
    }

    /// Removes a preview only after the durable Event and its verified sender
    /// endpoint have passed the normal schema, proof, authorization and reducer gates.
    pub fn bind_verified_final(
        &mut self,
        event: &arkret_sdk::Event,
        verified_sender_endpoint: &arkret_sdk::SignalSequenceEndpoint,
    ) -> garth::Result<Option<garth::MessageStreamPreview>> {
        let result = self.projection.revise(|projection| {
            projection.bind_committed_final(event, verified_sender_endpoint, None)
        });
        self.prune_admitted();
        result
    }

    pub(crate) fn next_deadline(&self) -> Option<arkret_canonical::Timestamp> {
        use arkret_models_collaboration::signal_message_stream::{
            MAX_MESSAGE_STREAM_LIFETIME_SECONDS, MESSAGE_STREAM_STALLED_AFTER_SECONDS,
        };
        self.projection
            .with_untracked(|projection| {
                projection
                    .previews()
                    .map(|preview| {
                        let expiry = preview.started_at
                            + jiff::SignedDuration::from_secs(
                                MAX_MESSAGE_STREAM_LIFETIME_SECONDS as i64,
                            );
                        if preview.status == garth::MessageStreamPreviewStatus::Active {
                            expiry.min(
                                preview.last_valid_at
                                    + jiff::SignedDuration::from_secs(
                                        MESSAGE_STREAM_STALLED_AFTER_SECONDS as i64,
                                    ),
                            )
                        } else {
                            expiry
                        }
                    })
                    .min()
            })
            .into_iter()
            .chain(
                self.admitted
                    .with_untracked(|signals| signals.iter().map(|signal| signal.expires_at).min()),
            )
            .min()
    }

    pub fn maintain(&mut self, now: arkret_canonical::Timestamp) {
        if self.next_deadline().is_none_or(|deadline| deadline > now)
            && !self.projection.with_untracked(|projection| {
                projection
                    .previews()
                    .any(|preview| now < preview.started_at || now < preview.last_valid_at)
            })
        {
            return;
        }
        self.projection.revise(|projection| {
            projection.mark_stalled(now);
            projection.expire(now);
        });
        self.prune_admitted();
    }

    pub fn visible_for(&self, realm_id: &str, strand_id: &str) -> Vec<MessageStreamCard> {
        self.projection.with(|projection| {
            projection
                .previews()
                .filter(|preview| {
                    preview.scope_ref.realm_id().is_some_and(|id| id.as_str() == realm_id)
                        && matches!(&preview.target_ref, arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand{strand_id:id} if id.as_str()==strand_id)
                        && matches!(
                            preview.status,
                            garth::MessageStreamPreviewStatus::Active
                                | garth::MessageStreamPreviewStatus::Stalled
                        )
                })
                .map(MessageStreamCard::from)
                .collect()
        })
    }
}

fn same_preview(
    left: &crate::runtime::projection::AdmittedSignal,
    right: &crate::runtime::projection::AdmittedSignal,
) -> bool {
    match (&left.payload, &right.payload) {
        (
            arkret_sdk::SignalPlaintext::MessageStream(left_frame),
            arkret_sdk::SignalPlaintext::MessageStream(right_frame),
        ) => left.domain == right.domain && left_frame.message_id() == right_frame.message_id(),
        _ => false,
    }
}

fn signal_matches_preview(
    signal: &crate::runtime::projection::AdmittedSignal,
    preview: &garth::MessageStreamPreview,
) -> bool {
    matches!(&signal.payload, arkret_sdk::SignalPlaintext::MessageStream(frame) if frame.message_id() == &preview.message_id)
        && signal.domain.sender_actor_id == preview.sender_actor_id
        && signal.domain.endpoint == preview.sender_endpoint
        && signal.domain.scope_ref == preview.scope_ref
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageStreamCard {
    pub sender_actor_id: String,
    pub message_id: String,
    pub text: String,
    pub truncated: bool,
    pub stalled: bool,
}

impl From<&garth::MessageStreamPreview> for MessageStreamCard {
    fn from(preview: &garth::MessageStreamPreview) -> Self {
        Self {
            sender_actor_id: crate::models::actor_presentation_id(&preview.sender_actor_id),
            message_id: preview.message_id.as_str().to_owned(),
            text: preview.text.clone(),
            truncated: preview.truncated,
            stalled: preview.status == garth::MessageStreamPreviewStatus::Stalled,
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_sdk::{
        AccountId, ActorId, CapabilityActionId, CommitStreamHead, MessageId, MessageStreamFormat,
        MessageStreamId, MessageStreamKeyframe, ScopeRef, SignalPlaintext, SignalProductAuthority,
        StreamCommitId, StreamRef,
    };

    use super::*;
    use crate::runtime::projection::AdmittedSignal;
    #[test]
    fn mounted_hub_requires_both_live_actions_before_body_side_effects() {
        let realm: arkret_sdk::RealmId = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
            .parse()
            .unwrap();
        let strand: arkret_sdk::StrandId = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv"
            .parse()
            .unwrap();
        let actor = ActorId::account(AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station-a.example".parse().unwrap(),
        ));
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let now: arkret_canonical::Timestamp = "2026-10-13T15:00:00.000Z".parse().unwrap();
        let event =
            arkret_sdk::EventId::from_digest(arkret_sdk::canonical::DigestSuite::Sha256, [7; 32]);
        let grant: arkret_models_kernel::governance::grant_constraint::CapabilityGrant = serde_json::from_value(serde_json::json!({
            "id":arkret_sdk::GrantId::from_event_id(&event), "schema":"ak.schema.capability.v1", "realm_id":realm,
            "issuer_actor_id":actor, "subject":actor, "actions":[CapabilityActionId::MESSAGE_STREAM_SEND,CapabilityActionId::MESSAGE_CREATE],
            "resources":[{"kind":"strand","realm_id":realm,"strand_id":strand}], "status":"active", "issued_at":"2026-10-01T00:00:00.000Z",
            "issuer_authority_refs":[{"kind":"realm_root","realm_id":realm,"authority_event_id":event,"authority_generation":"0"}],
            "authority_root_ref":{"kind":"realm_root","realm_id":realm,"authority_event_id":event,"authority_generation":"0"}, "authority_depth":1
        })).unwrap();
        let head = CommitStreamHead {
            stream_ref: StreamRef::Realm {
                realm_id: realm.clone(),
            },
            commit_id: StreamCommitId::from_digest([9; 32]),
            stream_position: 9,
        };
        let material = arkret_models_collaboration::SignalProductAuthority::Realm(Box::new(
            arkret_models_collaboration::RealmSignalProductAuthority {
                current_matches_historical: None,

                current_realm_head: head.clone(),
                grants: vec![grant.clone()],
                current_grants: Some(vec![grant]),
                historical_product_policies: vec![],
                current_product_policies: Some(vec![]),
                owner_actions: vec![],
                profile_actions: vec![],
                agent: None,
                applet: None,
            },
        ));
        let mut admitted = AdmittedSignal {
            sent_at: now,
            domain: arkret_sdk::SignalSequenceDomain {
                sender_actor_id: actor,
                endpoint: arkret_sdk::SignalSequenceEndpoint::AccountDevice {
                    device_id: arkret_sdk::DeviceId::new_v7_at(1_790_000_000_000),
                },
                scope_ref: scope,
            },
            signer_verification_method: arkret_sdk::DidUrl::new("did:web:alice.example#device-1")
                .unwrap(),
            product_authority: None,
            call_invitation: None,
            authority_commit_id: head.commit_id,

            payload: SignalPlaintext::MessageStream(arkret_sdk::MessageStreamFrame::Keyframe(
                MessageStreamKeyframe::new(
                    0,
                    arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
                        strand_id: strand.clone(),
                    },
                    MessageId::from_event_id(&event),
                    0,
                    MessageStreamId::new_v7_at(1_790_000_000_000),
                    0,
                    MessageStreamFormat::Plain,
                    "private preview body",
                    false,
                )
                .unwrap(),
            )),
            expires_at: now + jiff::SignedDuration::from_secs(30),
        };
        let app = glory::ui::App::memory();
        {
            let mut hub = MessageStreamHub::new(app.scope());
            assert!(hub.apply_admitted(&admitted, now).is_err());
            assert!(hub.visible_for(realm.as_str(), strand.as_str()).is_empty());
            let mut missing = material.clone();
            if let SignalProductAuthority::Realm(m) = &mut missing {
                m.grants[0].actions.pop();
            }
            admitted.product_authority = Some(Box::new(missing));
            assert!(hub.apply_admitted(&admitted, now).is_err());
            assert!(hub.visible_for(realm.as_str(), strand.as_str()).is_empty());
            let mut revoked = material.clone();
            if let SignalProductAuthority::Realm(m) = &mut revoked {
                m.current_grants.as_mut().unwrap().clear();
            }
            admitted.product_authority = Some(Box::new(revoked));
            assert!(hub.apply_admitted(&admitted, now).is_err());
            assert!(hub.visible_for(realm.as_str(), strand.as_str()).is_empty());
            admitted.product_authority = Some(Box::new(material));
            assert!(hub.apply_admitted(&admitted, now).is_ok());
            assert_eq!(
                hub.visible_for(realm.as_str(), strand.as_str())[0].text,
                "private preview body"
            );
            assert_eq!(hub.retained().len(), 1);
            hub.retain_eligible(&[]);
            assert!(hub.retained().is_empty());
            assert!(hub.visible_for(realm.as_str(), strand.as_str()).is_empty());
        }
    }
}
