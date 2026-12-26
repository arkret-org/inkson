#[derive(Clone)]
pub struct EndpointClients {
    transport: super::TransportClient,
}

impl EndpointClients {
    pub fn new(transport: super::TransportClient) -> Self {
        Self { transport }
    }

    pub(crate) fn from_http(http: arkret_sdk::http_client::Client) -> Self {
        Self::new(super::TransportClient::from_http(
            http,
            super::RequestContext::new(""),
        ))
    }

    pub fn account(&self) -> AccountEndpoints<'_> {
        AccountEndpoints {
            transport: &self.transport,
        }
    }

    pub fn mls(&self) -> MlsEndpoints<'_> {
        MlsEndpoints {
            transport: &self.transport,
        }
    }

    pub fn blob(&self) -> super::BlobEndpoints<'_> {
        super::BlobEndpoints::new(&self.transport)
    }

    pub fn keys(&self) -> KeysEndpoints<'_> {
        KeysEndpoints {
            transport: &self.transport,
        }
    }

    pub fn media(&self) -> super::MediaEndpoints<'_> {
        super::MediaEndpoints::new(&self.transport)
    }
}

pub struct MlsEndpoints<'a> {
    transport: &'a super::TransportClient,
}

pub struct KeysEndpoints<'a> {
    transport: &'a super::TransportClient,
}

impl KeysEndpoints<'_> {
    pub async fn receive_device_messages(
        &self,
    ) -> anyhow::Result<crate::models::DeviceMessagesGetResponseBody> {
        self.receive_device_messages_page(None, None).await
    }

    pub async fn receive_device_messages_page(
        &self,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> anyhow::Result<crate::models::DeviceMessagesGetResponseBody> {
        let after = after.map(str::trim).filter(|value| !value.is_empty());
        self.transport
            .http()
            .receive_device_messages(after, limit)
            .await
            .map_err(|error| anyhow::anyhow!("receive device messages: {error}"))
    }

    pub async fn ack_device_messages(
        &self,
        body: &crate::models::DeviceMessagesAcknowledgementRequestBody,
    ) -> anyhow::Result<crate::models::DeviceMessagesAcknowledgementResponseBody> {
        self.transport
            .http()
            .ack_device_messages(body)
            .await
            .map_err(|error| anyhow::Error::new(error).context("ack device messages"))
    }

    /// Resolve a scanned/pasted pairing token into the staged bootstrap or
    /// same-account authenticated preview (`ak.open.device_pairing.read.resolve.v1`).
    pub async fn device_pairing_resolve(
        &self,
        body: &arkret_sdk::DevicePairingResolveRequestBody,
    ) -> anyhow::Result<arkret_sdk::DevicePairingResolveResponseBody> {
        let http = self.transport.http();
        let resolved = http.device_pairing_resolve(body).await?;
        crate::identity::device_pairing::check_bootstrap_station(http, resolved.bootstrap())?;
        Ok(resolved)
    }

    /// Claim a typed-in eight-character pairing code
    /// (`ak.gate.account.device_pairing.command.claim_code.v1`). The caller's own
    /// accepted-device session supplies the account, so this is the typed
    /// sibling of the short-link resolve rather than a weaker code-only
    /// authorization branch: it returns the same bootstrap plus the target
    /// proof and candidate PoP, together with the durable `claim_request_id`
    /// bound to the current device authorization (`0810` §2.1).
    pub async fn device_pairing_claim_code(
        &self,
        body: &arkret_sdk::DevicePairingCodeClaimRequestBody,
    ) -> anyhow::Result<(
        arkret_sdk::DevicePairingCodeClaimResponseBody,
        arkret_wire::RequestId,
    )> {
        let http = self.transport.http();
        let gate = crate::identity::account_auth::resolve_principal_gate_account_base_url(
            http.base_url().as_str(),
        )
        .await?;
        let scope = crate::secure_key_store::active_device_seed_scope()
            .ok_or_else(|| anyhow::anyhow!("missing active pairing device"))?;
        let authorization = || {
            crate::identity::device_directory::cached_device_authorize_event_id(
                &scope.authority.to_string(),
                scope.device_id.as_str(),
            )
        };
        let event = authorization().ok_or_else(|| {
            anyhow::anyhow!("refresh the current device authorization before claiming")
        })?;
        let store = crate::secure_key_store::default_secure_key_store("inkson");
        let slot = crate::secure_key_store::account_scoped_device_key(&format!(
            "pairing_claim_{}",
            arkret_canonical::canonical_sha256(&(&event, body))?
        ))?;
        if store.read_secret_bytes_durable(&slot).await?.is_none() {
            let candidate =
                arkret_wire::RequestId::new(arkret_identifiers::new_prefixed_uuid7("ak:request:"))
                    .map_err(anyhow::Error::from)?;
            // All tabs must send the same durable winner, including after a lost response.
            store
                .compare_exchange_secret_bytes_durable(&slot, None, candidate.as_str().as_bytes())
                .await?;
        }
        let saved = store
            .read_secret_bytes_durable(&slot)
            .await?
            .ok_or_else(|| anyhow::anyhow!("pending pairing intent disappeared"))?;
        let claim_request_id = match std::str::from_utf8(&saved)
            .ok()
            .and_then(|raw| arkret_wire::RequestId::new(raw).ok())
        {
            Some(valid) => valid,
            None => {
                let candidate = arkret_wire::RequestId::new(
                    arkret_identifiers::new_prefixed_uuid7("ak:request:"),
                )
                .map_err(anyhow::Error::from)?;
                anyhow::ensure!(
                    store
                        .compare_exchange_secret_bytes_durable(
                            &slot,
                            Some(&saved),
                            candidate.as_str().as_bytes(),
                        )
                        .await?,
                    "pending pairing claim intent changed concurrently"
                );
                candidate
            }
        };
        anyhow::ensure!(
            crate::secure_key_store::active_device_seed_scope()
                .is_some_and(|active| active.authority == scope.authority
                    && active.device_id == scope.device_id)
                && authorization().as_ref() == Some(&event),
            "pairing claimant or pending intent changed",
        );
        let claim = http
            .with_account_gate(&gate)?
            .device_pairing_claim_code(body, &claim_request_id)
            .await?;
        crate::identity::device_pairing::check_bootstrap_station(http, &claim.bootstrap)?;
        anyhow::ensure!(
            claim.bootstrap.pairing_code == body.pairing_code,
            "claim changed the pairing code"
        );
        Ok((claim, claim_request_id))
    }
}

// A server hint is a floor. Stop if the next exact retry would outlive
// the request or the local budget, including after a suspended browser wakes.
pub(super) fn pending_claim_delay(
    schedule: &mut arkret_retry::RetrySchedule,
    hint: arkret_sdk::http_client::RetryHint,
    remaining: std::time::Duration,
) -> Option<std::time::Duration> {
    if schedule.exhausted() || hint == arkret_sdk::http_client::RetryHint::MalformedOrOverflow {
        return None;
    }
    let delay =
        schedule.next_delay_with_hint(hint.delay_ms().map(std::time::Duration::from_millis));
    (delay < remaining).then_some(delay)
}

impl MlsEndpoints<'_> {
    /// Fetch one unverified 0332 removal-targets projection from this member's
    /// Account Station over the authenticated session. Callers MUST verify the
    /// current governance identity, generation and winning tree coordinates with
    /// `arkret_sdk::verify_mls_removal_targets`.
    pub async fn unverified_removal_targets(
        &self,
        request: &arkret_sdk::MlsRemovalTargetsReadRequestBody,
    ) -> anyhow::Result<arkret_sdk::MlsRemovalTargetsReadResponseBody> {
        request.validate().map_err(anyhow::Error::from)?;
        let client =
            crate::transport::own_station_results::client_for_http(self.transport.http()).await?;
        anyhow::ensure!(
            request.caller_actor_id.as_account_id() == Some(client.session()?.account_id()),
            "Call removal query belongs to another session"
        );
        let response = client
            .self_mls_removal_targets(request)
            .await?
            .into_value()?;
        response
            .validate_for_request(request)
            .map_err(anyhow::Error::from)?;
        Ok(response)
    }

    pub(crate) async fn prepare_key_packages(
        &self,
        device_id: &str,
        records: &[arkret_sdk::MlsKeyPackageRecord],
    ) -> anyhow::Result<(
        arkret_models_crypto::KeyPackagesUploadRequestBody,
        arkret_wire::MlsJoinSigner,
    )> {
        let signer = crate::event_signer::active_signer().ok_or_else(|| {
            anyhow::anyhow!(
                "keypackages/upload endpoint_signature requires an active event-signer (fail-closed)"
            )
        })?;
        let first = records
            .first()
            .ok_or_else(|| anyhow::anyhow!("KeyPackage upload batch is empty"))?;
        let requested_device_id = arkret_sdk::DeviceId::new(device_id.trim().to_owned())?;
        let (principal_id, device_id) = match &first.endpoint {
            arkret_sdk::MlsEndpointIdentity::HumanDevice {
                principal_id,
                device_id,
            } if device_id == &requested_device_id => (principal_id.clone(), device_id.clone()),
            arkret_sdk::MlsEndpointIdentity::RealmDevice { .. } => {
                anyhow::bail!("Bot endpoints require Applet authorization")
            }
            arkret_sdk::MlsEndpointIdentity::HumanDevice { .. } => {
                anyhow::bail!("KeyPackage endpoint device differs from upload signer device")
            }
            arkret_sdk::MlsEndpointIdentity::AgentRuntime { .. } => {
                anyhow::bail!("Agent KeyPackage requires the agent-authorized upload flow")
            }
        };
        if records
            .iter()
            .any(|record| record.endpoint != first.endpoint || record.actor_id != first.actor_id)
        {
            anyhow::bail!("KeyPackage upload batch mixes endpoint identities");
        }
        let keypackages = records
            .iter()
            .map(crate::mls_api_helpers::mls_key_package_record_upload_entry)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let authorization_event_ref =
            crate::mls::admission::current_requester_device_authorize_event_id(
                self.transport.http(),
                device_id.as_str(),
            )
            .await
            .map_err(anyhow::Error::msg)?;
        let owner = arkret_wire::MlsJoinSigner {
            actor_id: first.actor_id.clone(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: device_id.clone(),
            },
            authorization_event_ref,
            verification_method: arkret_wire::DidUrl::new(signer.verification_method())
                .map_err(anyhow::Error::msg)?,
        };
        if first.actor_id.signing_principal_id() != Some(&principal_id) {
            anyhow::bail!("KeyPackage actor does not match endpoint");
        }
        let authority = first
            .actor_id
            .as_account_id()
            .ok_or_else(|| anyhow::anyhow!("human MLS endpoint requires account"))?;
        let bundle = garth::endpoint_auth::retained_directory_device(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            authority,
            &device_id,
            &owner.authorization_event_ref,
            arkret_canonical::Timestamp::now(),
        )?;
        for record in records {
            let bytes = arkret_sdk::base64url_decode(record.keypackage.as_bytes())?;
            let bundle_ref = arkret_sdk::mls::endpoint_bundle_ref_from_key_package_bytes(&bytes)?;
            anyhow::ensure!(
                bundle_ref.as_ref() == Some(&bundle.endpoint_bundle_ref),
                "MLS package was created under different endpoint authority"
            );
            let leaf = arkret_sdk::mls::author_leaf_from_key_package_bytes(&bytes, 0)?;
            let expected = arkret_sdk::canonical::ed25519_pubkey_to_did_key_multibase(
                &leaf
                    .signature_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid MLS signing key"))?,
            );
            anyhow::ensure!(
                signer.public_key_multibase().as_deref() == Some(expected.as_str()),
                "MLS package signing key differs from active device"
            );
        }
        let body = arkret_models_crypto::KeyPackagesUploadRequestBody {
            endpoint_auth_bundles: vec![bundle],
            actor_id: first.actor_id.clone(),
            endpoint: arkret_wire::EndpointId::Device { device_id },
            agent_key_authorize_event_id: None,
            keypackages,
        };
        body.validate_shape().map_err(anyhow::Error::msg)?;
        Ok((body, owner))
    }

    pub(crate) async fn publish_key_packages(
        &self,
        body: &arkret_models_crypto::KeyPackagesUploadRequestBody,
        owner: &arkret_wire::MlsJoinSigner,
    ) -> anyhow::Result<arkret_sdk::KeyPackagesUploadResponseBody> {
        let device = body
            .endpoint
            .device_id()
            .ok_or_else(|| anyhow::anyhow!("missing upload device"))?;
        let signer = crate::event_signer::active_signer()
            .ok_or_else(|| anyhow::anyhow!("no active device signer"))?;
        let current = crate::mls::admission::current_requester_device_authorize_event_id(
            self.transport.http(),
            device.as_str(),
        )
        .await
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            owner.actor_id == body.actor_id
                && owner.endpoint
                    == (arkret_wire::EndpointId::Device {
                        device_id: device.clone()
                    })
                && current == owner.authorization_event_ref
                && signer.device_id() == Some(device.as_str())
                && signer.verification_method() == owner.verification_method.as_str(),
            "The original upload device authorization is no longer valid"
        );
        Ok(self.transport.http().keypackages_upload(body).await?)
    }

    pub(crate) async fn verified_keypackage_disposal(
        &self,
        reference: &arkret_sdk::Hash,
    ) -> anyhow::Result<bool> {
        let request = arkret_wire::KeyPackageDisposalRequestBody {
            keypackage_ref: arkret_wire::NonEmptyString::new(reference.as_str())
                .map_err(anyhow::Error::msg)?,
        };
        let response = self
            .transport
            .http()
            .self_keypackage_disposal(&request)
            .await?;
        Ok(matches!(
            response,
            arkret_wire::KeyPackageDisposalResponseBody::Disposable {
                disposable: true,
                ref keypackage_ref,
                ..
            } if keypackage_ref.as_str() == request.keypackage_ref.as_str()
        ))
    }

    pub async fn revoke_key_packages(
        &self,
        device_id: &arkret_sdk::DeviceId,
        keypackage_refs: Vec<String>,
    ) -> anyhow::Result<arkret_sdk::KeyPackagesRevokeResponseBody> {
        if keypackage_refs.is_empty() {
            anyhow::bail!("KeyPackage revoke batch is empty");
        }
        let body = arkret_models_crypto::KeyPackagesRevokeRequestBody {
            keypackage_refs,
            endpoint: arkret_wire::EndpointId::Device {
                device_id: device_id.clone(),
            },
            agent_key_authorize_event_id: None,
            reason: None,
        };
        self.transport
            .http()
            .keypackages_revoke(&body)
            .await
            .map_err(anyhow::Error::from)
    }

    pub async fn consume_key_package(
        &self,
        request: &arkret_sdk::RecipientMlsDurableReceipt,
    ) -> anyhow::Result<arkret_sdk::KeyPackagesConsumeResponseBody> {
        let fence = crate::mls::welcome_consume::recipient_fence(request)?;
        let source = super::own_station_results::client_for_http(self.transport.http()).await?;
        let station = self.transport.describe_cached().await?.service_id.clone();
        fence.check_session_identity()?;
        anyhow::ensure!(
            request.recipient_id == station
                && fence.belongs_to_account(source.session()?.account_id()),
            "durable request belongs to another Account Station or session"
        );
        let response = self.transport.http().keypackages_consume(request).await?;
        source.check_session()?;
        fence.check_session_identity()?;
        Ok(response)
    }

    /// Read the exact outcome of the claim a Welcome names from this
    /// endpoint's own Account Station (`ak.self.keys.keypackage_claim.read.resolve.v1`)
    /// and verify its receipt before anything is decrypted
    /// (device-lifecycle.md §9 `claims/query`). The receipt must be this
    /// Station's own, signed under its service key effective at `claimed_at`.
    pub async fn own_key_package_claim(
        &self,
        claim_id: &arkret_wire::KeypackageClaimId,
    ) -> anyhow::Result<(
        arkret_sdk::KeyPackagesClaimResponseBody,
        arkret_sdk::DidCoreId,
    )> {
        let station = self.transport.describe_cached().await?.service_id.clone();
        let outcome = self
            .transport
            .http()
            .keypackages_claim_query(&arkret_sdk::KeyPackagesClaimQueryRequestBody {
                claim_id: claim_id.clone(),
            })
            .await
            .map_err(anyhow::Error::from)?;
        outcome
            .validate_shape()
            .map_err(|error| anyhow::anyhow!("KeyPackage claim outcome is invalid: {error}"))?;
        let receipt = &outcome.claim_receipt;
        if receipt.destination_id != station {
            anyhow::bail!("KeyPackage claim receipt is not this Station's own");
        }
        let resolution = self
            .transport
            .http()
            .open_service_resolution(&receipt.destination_id)
            .await
            .map_err(anyhow::Error::from)?;
        arkret_sdk::verify_keypackage_claim_outcome(&outcome, &resolution).map_err(|error| {
            anyhow::anyhow!("KeyPackage claim receipt signature is invalid: {error}")
        })?;
        garth::endpoint_auth::verify_claim_endpoints(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            &outcome,
            None,
        )
        .await?;
        Ok((outcome, station))
    }

    pub async fn claim_key_package(
        &self,
        target_principal_id: &str,
        effective_scope: &arkret_sdk::ScopeRef,
        requester: &str,
        requester_device_id: &str,
        destination_id: Option<&str>,
        claim_request_token: &str,
        target_device_id: Option<&str>,
        mls_group_id: &str,
        target_agent: Option<&arkret_sdk::MlsEndpointIdentity>,
        target_membership_commit_id: Option<&arkret_sdk::StreamCommitId>,
        authority: Option<&crate::mls::private_admission::ClaimAuthority>,
        sidecar: Option<&arkret_sdk::SidecarView>,
    ) -> anyhow::Result<arkret_sdk::KeyPackagesClaimResponseBody> {
        let destination_id = destination_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "KeyPackage claim requires the destination Station from the accepted invitee AccountId"
                )
            })?;
        let source_id = self.transport.describe_cached().await?.service_id.clone();
        let requester_device_authorize_event_id =
            crate::mls::admission::current_requester_device_authorize_event_id(
                self.transport.http(),
                requester_device_id,
            )
            .await
            .map_err(anyhow::Error::msg)?;
        let body = crate::mls_api_helpers::build_mls_keypackage_claim_request(
            target_principal_id,
            effective_scope,
            requester,
            requester_device_id,
            &requester_device_authorize_event_id,
            source_id.as_str(),
            destination_id,
            claim_request_token,
            target_device_id,
            mls_group_id,
            target_agent,
            target_membership_commit_id,
            authority,
        )?;
        let body = if let Some(view) = sidecar {
            crate::mls::private_admission::freeze_sidecar_claim(body, view).await?
        } else if authority.is_some()
            || (target_membership_commit_id.is_some()
                && target_agent.is_none()
                && matches!(body.intended_scope, arkret_sdk::ScopeRef::Realm { .. }))
        {
            crate::mls::private_admission::freeze_claim(body).await?
        } else {
            body
        };

        // A remote claim is relayed durably. Replay the exact frozen body
        // until its result arrives; re-signing or minting a new request would
        // reserve a different KeyPackage on every retry.
        let deadline =
            (crate::clock::now_utc() + jiff::SignedDuration::from_secs(30)).min(body.expires_at);
        let outcome = if let Some(view) = sidecar {
            use arkret_models_collaboration::sidecar_operations::{
                SidecarEnsureHttpBody, SidecarEnsureJournalEntry, SidecarEnsureResponseBody,
            };
            let request = SidecarEnsureJournalEntry {
                idempotency_key: arkret_sdk::IdempotencyKey::new(
                    body.claim_request_token.to_string(),
                )
                .map_err(anyhow::Error::msg)?,
                body: SidecarEnsureHttpBody {
                    realm_id: Some(view.sidecar.id.clone()),
                    claim_confirmed_agent_keypackages: Some(true),
                    confirmed_agent_claim_requests: Some(vec![body.clone()]),
                    ..Default::default()
                },
            };
            let verified = arkret_sdk::VerifiedSubmission::verify(request, |_| {
                unreachable!("claim-only request carries no Events")
            })?;
            let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
            let SidecarEnsureResponseBody::Existing {
                sidecar_view,
                mut claimed_agent_keypackages,
            } = garth::sidecar_founding::update(self.transport.http(), &verified, || {
                fence.check().is_ok()
            })
            .await?
            else {
                anyhow::bail!("unexpected Sidecar claim result")
            };
            anyhow::ensure!(
                sidecar_view.current_permissions == view.current_permissions
                    && sidecar_view.mls_context == view.mls_context,
                "Sidecar audience changed during claim"
            );
            claimed_agent_keypackages
                .pop()
                .ok_or_else(|| anyhow::anyhow!("Sidecar omitted claimed endpoint"))?
        } else {
            let mut schedule = arkret_retry::RetrySchedule::arkret_default();
            loop {
                match self.transport.http().keypackages_claim(&body).await {
                    Ok(outcome) => break outcome,
                    Err(error)
                        if error.error_code()
                            == Some(arkret_sdk::ErrorCode::TemporarilyUnavailable) =>
                    {
                        let remaining_ms = deadline
                            .as_millisecond()
                            .saturating_sub(crate::clock::now_utc().as_millisecond());
                        let Some(delay) = pending_claim_delay(
                            &mut schedule,
                            error.retry_hint(),
                            std::time::Duration::from_millis(remaining_ms.max(0) as u64),
                        ) else {
                            return Err(error.into());
                        };
                        crate::runtime_helpers::sleep_for(delay).await;
                        if crate::clock::now_utc() >= deadline {
                            return Err(error.into());
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        self.verify_claim(body, outcome).await
    }

    pub(crate) async fn verify_claim(
        &self,
        body: arkret_sdk::KeyPackagesClaimRequestBody,
        outcome: arkret_sdk::KeyPackagesClaimResponseBody,
    ) -> anyhow::Result<arkret_sdk::KeyPackagesClaimResponseBody> {
        let source_id = self.transport.describe_cached().await?.service_id.clone();
        let expected_service_binding = body.service_binding.clone();
        let expected_request_digest =
            arkret_sdk::Hash::new(arkret_sdk::canonical::canonical_sha256(&body)?)?;
        outcome
            .validate_shape()
            .map_err(|error| anyhow::anyhow!("KeyPackage claim outcome is invalid: {error}"))?;
        let receipt = &outcome.claim_receipt;
        outcome.validate_for_request(&body)?;
        if receipt.source_id != expected_service_binding.source_id
            || receipt.destination_id != expected_service_binding.destination_id
            || receipt.request_digest != expected_request_digest
            || receipt.expires_at <= arkret_canonical::Timestamp::now()
        {
            anyhow::bail!(
                "KeyPackage claim receipt does not bind the exact authorized request and service route"
            );
        }
        let destination_resolution = if receipt.destination_id == source_id {
            self.transport
                .http()
                .open_service_resolution(&receipt.destination_id)
                .await?
        } else {
            // The receipt's method is only a DID locator. Its native history
            // and exact service identity supply the key independently.
            let did = arkret_sdk::verification_method_did(receipt.signature.kid.as_str())?;
            crate::media::service_route::authenticated_candidate_from_did(
                &reqwest::Client::new(),
                &receipt.destination_id,
                "station",
                &did,
                crate::clock::now_utc(),
            )
            .await?
            .resolution
        };
        arkret_sdk::verify_keypackage_claim_outcome(&outcome, &destination_resolution).map_err(
            |error| anyhow::anyhow!("KeyPackage claim receipt signature is invalid: {error}"),
        )?;
        garth::endpoint_auth::verify_claim_endpoints(
            crate::secure_key_store::default_secure_key_store("inkson").as_ref(),
            &outcome,
            Some(arkret_canonical::Timestamp::now()),
        )
        .await?;
        Ok(outcome)
    }
}

pub struct AccountEndpoints<'a> {
    transport: &'a super::TransportClient,
}

impl AccountEndpoints<'_> {
    pub async fn contacts(&self) -> anyhow::Result<crate::models::ContactPage> {
        crate::transport::account::contacts(self.transport.http()).await
    }
}
