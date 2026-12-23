use super::*;

impl Builder {
    pub(super) fn new(input: &BuildInput) -> Result<Self> {
        let authority = mock_service_authority()?;
        use arkret_identity::DidResolver as _;
        let seed: [u8; 32] = base64url_decode(&input.seed_b64url)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("fixture producer seed must contain 32 bytes"))?;
        let endpoint = url::Url::parse(if input.directed_invite {
            "https://bob.example/"
        } else {
            "https://alice.example/"
        })?;
        let root_seed = if input.directed_invite {
            [81; 32]
        } else {
            [82; 32]
        };
        let root_multibase = ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .as_bytes(),
        );
        let next = ed25519_pubkey_to_did_key_multibase(
            ed25519_dalek::SigningKey::from_bytes(&[83; 32])
                .verifying_key()
                .as_bytes(),
        );
        let inception = arkret_signatures::webvh::prepare_principal_inception(
            &arkret_signatures::webvh::PrincipalInceptionInput {
                principal_endpoint: &endpoint,
                provider_endpoint: &endpoint,
                local_id: if input.directed_invite {
                    "bob"
                } else {
                    "alice"
                },
                also_known_as: &[],
                version_created_at: at(0),
                root_seed: &root_seed,
                next_root_public_key_multibase: &next,
                witness_policy: None,
            },
        )?;
        let did = Did::new(inception.did.clone())?;
        let mut resolver = arkret_identity::DidWebvhResolver::new();
        resolver.insert_verified(
            &did,
            arkret_identity::DidWebvhDocumentHttpResponse {
                url: arkret_identity::DidWebvhResolver::document_url(&did)?,
                content_type: "application/json".into(),
                body: serde_json::to_vec(&inception.log_entry["state"])?,
            },
            arkret_identity::DidWebvhLogHttpResponse {
                url: arkret_identity::DidWebvhResolver::log_url(&did)?,
                content_type: "application/jsonl".into(),
                body: serde_json::to_vec(&inception.log_entry)?,
            },
            None,
        )?;
        resolver.resolve_did(&did)?;
        let principal = arkret_wire::project_did_to_core_id(&did)?;
        let producer_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let device_id = DeviceId::new(input.device_id.clone())?;
        let device_signer = inkson::event_signer::build_ed25519_device_signer(
            seed,
            did.as_str(),
            device_id.as_str(),
        );
        let signer = Ed25519PayloadSigner::from_did_key_seed(
            seed,
            did.clone(),
            DidUrl::new(format!("{did}#{device_id}")).map_err(anyhow::Error::msg)?,
        );
        let actor = ActorId::account(AccountId::new(
            principal.clone(),
            authority.service_id.clone(),
        ));
        let multibase =
            ed25519_pubkey_to_did_key_multibase(producer_key.verifying_key().as_bytes());
        let root_method = DidUrl::new(format!("did:key:{root_multibase}#{root_multibase}"))
            .map_err(anyhow::Error::msg)?;
        let mut cert = arkret_test_kit::endpoint_auth::generation_cert_with_hpke(
            actor.as_account_id().unwrap().clone(),
            device_id.clone(),
            root_method.clone(),
            root_seed,
            seed,
            at(0),
            [17; 32],
        )?;
        let policy = arkret_test_kit::endpoint_auth::bind_founding_policy(
            &mut cert,
            &did,
            TrustDomainId::new("ak:trust_domain:server.local")?,
            seed,
            root_seed,
        )?;
        let bundle = arkret_wire::EndpointAuthBundle {
            service_resolutions: Vec::new(),
            account_id: actor.as_account_id().unwrap().clone(),
            did_webvh_control_proof: arkret_identity::build_webvh_method_history_evidence(
                &serde_json::from_value(inception.log_entry["state"].clone())?,
                vec![inception.log_entry.clone()],
                vec![],
            )?,
            generation_entries: vec![arkret_wire::EndpointGenerationEntry {
                certificate: cert.clone(),
                policy_updates: Vec::new(),
            }],
            capability_certificates: Vec::new(),
        };
        let endpoint_auth_bundle = arkret_wire::EndpointAuthBundleEntry {
            endpoint_bundle_id: bundle.content_id()?,
            bundle,
        };
        let mut authorize = DeviceAuthorizePayload {
            account_generation_certificate: Some(cert),
            endpoint_capability_certificate: None,
            expected_control_commit_id: None,
            expected_device_commit_id: None,
            device_id: device_id.clone(),
            device_public_key_did: arkret_wire::DidKey::new(format!("did:key:{multibase}"))
                .map_err(anyhow::Error::msg)?,
            hpke_key: NonEmptyString::new(arkret_sdk::encode_multibase_base58btc(
                [vec![0xec, 0x01], vec![17; 32]].concat(),
            ))
            .map_err(anyhow::Error::msg)?,
            algorithms: ["Ed25519", "HPKE-X25519-HKDF-SHA256-AES128GCM"]
                .into_iter()
                .map(|s| NonEmptyString::new(s).map_err(anyhow::Error::msg))
                .collect::<Result<_>>()?,
            device_key_algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
            authorized_by: DeviceOrPrincipalRef::Principal(principal.clone()),
            scopes: None,
            not_before: at(0),
            expires_at: None,
            authorization_binding_kind: DeviceAuthorizationBindingKind::RegistrationAnchor,
            authorized_device_generation: 1,
            device_signature: SignatureMaterial::NonEmptyString(
                NonEmptyString::new("pending").map_err(anyhow::Error::msg)?,
            ),
            recovery_session_id: None,
            pairing_challenge_transcript_digest: None,
            pairing_proof_context: None,
            applet_id: None,
        };
        let possession = device_signer
            .sign_raw(&authorize.device_possession_signature_input(actor.as_account_id().unwrap())?)
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        authorize.device_signature = SignatureMaterial::NonEmptyString(
            NonEmptyString::new(base64url_encode(possession)).map_err(anyhow::Error::msg)?,
        );
        let descriptor = FoundingDeviceDescriptor {
            descriptor_version: 1,
            device_id,
            device_public_key_did: authorize.device_public_key_did.clone(),
            device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
            device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
            hpke_key: authorize.hpke_key.clone(),
            hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
            algorithms: authorize.algorithms.clone(),
            founding_authorize_payload_digest: device_authorize_payload_digest(
                &serde_json::to_value(&authorize)?,
                DigestSuite::Sha256,
            )?,
        };
        let version = inception.log_entry["versionId"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("principal inception version missing"))?
            .to_owned();
        let mut create = arkret_event_draft::bootstrap::build_self_principal_pcr_create(
            arkret_event_draft::bootstrap::SelfPrincipalPcrCreateInput {
                principal_id: principal,
                governance_station_id: authority.service_id.clone(),
                principal_did: did.clone(),
                genesis_salt: GenesisSalt::new(base64url_encode([33; 32]))?,
                trust_domain: TrustDomainId::new("ak:trust_domain:server.local")?,
                initial_resolution: ResolutionCommitment {
                    did: did.clone(),
                    method_history_head: version.clone(),
                    version_id: version.clone(),
                },
                founding_device_descriptor: descriptor,
                initial_join_rule: JoinRule::Closed,
                initial_history_access: HistoryAccess::SinceJoin,
                initial_discoverability: Discoverability::Secret,
                created_at: at(0),
            },
        )?;
        let root = Ed25519PayloadSigner::from_did_key_seed(
            root_seed,
            Did::new(format!("did:key:{root_multibase}"))?,
            root_method,
        );
        arkret_sdk::signatures::sign_event(
            &mut create,
            &root,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(0)),
        )?;
        let source_create = commit(
            &authority.verification_method,
            &authority.signing_key,
            &create,
            0,
            None,
            create.event_id.clone(),
            None,
        )?;
        let mut authorization = TypedEventDraft::<event_spec::DeviceAuthorize>::new(
            ScopeRef::Realm {
                realm_id: RealmId::from_event_id(&create.event_id),
            },
            actor.clone(),
            authorize,
        )?
        .author_with_digest_suite(at(1), DigestSuite::Sha256)?;
        arkret_sdk::signatures::sign_event(
            &mut authorization,
            &signer,
            arkret_sdk::signatures::SignEventOptions::new().with_created_at(at(1)),
        )?;
        arkret_event_draft::bootstrap::build_pcr_genesis_unit(
            create.event().clone(),
            authorization.event().clone(),
            arkret_test_kit::pcr_genesis::sign_initial_policy(
                authorization.event(),
                policy,
                &signer,
            )?,
        )?;
        let resolution = PrincipalResolutionProjection {
            did: did.clone(),
            method_history_head: version.clone(),
            version_id: version,
            resolution_event_ref: source_create.event_ref.to_string(),
            updated_at: at(0),
        };
        let source_commit = commit(
            &authority.verification_method,
            &authority.signing_key,
            &authorization,
            1,
            Some(source_create.commit_id.clone()),
            source_create.event_ref.clone(),
            None,
        )?;
        let source_authorization = CommittedEventFullView {
            commit: source_commit,
            event: authorization.into_event(),
        };
        let source_create = CommittedEventFullView {
            commit: source_create,
            event: create.into_event(),
        };
        let key = arkret_models_identity::signer_key_operations::ResolvedSignerKey {
            public_key_base64url: Base64UrlString::new(base64url_encode(
                producer_key.verifying_key().as_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
            authorization_ref: CommittedEventRef {
                event_id: source_authorization.event.event_id.clone(),
                commit_id: source_authorization.commit.commit_id.clone(),
                stream_ref: source_authorization.commit.stream_ref.clone(),
                stream_position: 1,
            },
            revision_anchor: CurrentRevision {
                commit_id: source_authorization.commit.commit_id.clone(),
                stream_position: 1,
            },
            governance_generation: 0,
        };
        key.validate()?;
        let identity = FixtureIdentity {
            endpoint_auth_bundle,
            did,
            account_id: actor.as_account_id().unwrap().clone(),
            principal_control_realm_id: source_authorization
                .event
                .require_realm_id()
                .unwrap()
                .clone(),
            document: inception.log_entry["state"].clone(),
            inception_log_entry: inception.log_entry.clone(),
            resolution,
        };
        let mut result = Self {
            authority,
            actor,
            signer,
            key,
            source_create,
            source_authorization,
            identity,
            events: vec![],
            facts: vec![],
            rows: vec![],
            ids: BTreeMap::new(),
            public_blobs: BTreeMap::new(),
            managed_agent: None,
            invite_recipient: None,
            directed_invite: input.directed_invite,
        };
        result.managed_agent = Some(result.build_managed_agent(&seed, &input.device_id)?);
        if input.directed_invite {
            let recipient = BuildInput {
                salt: 10,
                title: String::new(),
                seed_b64url: default_seed(),
                device_id: default_device(),
                board: false,
                empty_board: true,
                encrypted: false,
                demo_notification: false,
                demo_event_redaction: false,
                demo_search_policy: None,
                directed_invite: false,
                plaintext_visible_services: None,
            };
            result.invite_recipient = Some(Box::new(Self::new(&recipient)?));
        }
        Ok(result)
    }

    pub(super) fn source_commit(
        &self,
        event: Event,
        position: u64,
        previous: Option<StreamCommitId>,
        genesis: EventId,
    ) -> Result<CommittedEventFullView> {
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        ensure!(
            event.actual_signer() == &self.actor,
            "managed source must be executed by its real controller"
        );
        arkret_sdk::validate_event_payload(&event.kind, &serde_json::to_value(&event.payload)?)?;
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("managed source proof missing"))?;
        arkret_signatures::verify_event_producer_proof(
            &event,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: base64url_decode(self.key.public_key_base64url.as_str())?,
            },
            DigestSuite::Sha256,
        )?;
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            endpoint_bundle_id: self
                .identity
                .endpoint_auth_bundle
                .endpoint_bundle_id
                .clone(),
            event_id: event.event_id.clone(),
            actor: self.actor.clone(),
            device_id: self.source_authorization.event.payload["device_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("controller device missing"))?
                .parse()?,
            verification_method: proof.verification_method.clone(),
            key: self.key.clone(),
            accepted_at: event.created_at,
        };
        fact.validate_event_binding(&event, DigestSuite::Sha256)?;
        let accepted = commit(
            &self.authority.verification_method,
            &self.authority.signing_key,
            &event,
            position,
            previous,
            genesis,
            Some(fact.digest()?),
        )?;
        let full = CommittedEventFullView {
            event,
            commit: accepted,
        };
        fact.validate_commit_binding(&full, DigestSuite::Sha256)?;
        Ok(full)
    }

    pub(super) fn verify_provision(
        &self,
        request: AgentProvisionRequestBody,
        device_seed: &[u8; 32],
        device_id: &str,
    ) -> Result<()> {
        arkret_signatures::agent::verify_agent_provision(&request)?;
        ensure!(
            request.provision_event.event.require_realm_id()?
                == self.identity.principal_control_realm_id
        );
        let key = ed25519_dalek::SigningKey::from_bytes(device_seed);
        let context = ProducerVerificationContext {
            actor: self.actor.clone(),
            verification_method: DidUrl::new(format!("{}#{device_id}", self.identity.did))
                .map_err(anyhow::Error::msg)?,
            public_key: arkret_sdk::signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            },
            digest_suite: DigestSuite::Sha256,
        };
        VerifiedSubmission::verify(request, |_| Ok(context.clone()))?;
        Ok(())
    }

    pub(super) fn build_managed_agent(
        &self,
        device_seed: &[u8; 32],
        device_id: &str,
    ) -> Result<ManagedAgentFixture> {
        use arkret_models_identity::handle::HandleVisibility;
        let controller = self
            .actor
            .as_account_id()
            .ok_or_else(|| anyhow::anyhow!("controller Account missing"))?;
        let seed = if self.directed_invite {
            [42; 32]
        } else {
            [41; 32]
        };
        let birth = ed25519_dalek::SigningKey::from_bytes(&seed);
        let did = Did::new(format!(
            "did:key:{}",
            ed25519_pubkey_to_did_key_multibase(birth.verifying_key().as_bytes())
        ))?;
        let head = canonical::sha256_digest(did.as_str().as_bytes());
        let agent_id = project_did_to_core_id(&did)?;
        let account_id = AccountId::new(agent_id.clone(), controller.station_id.clone());
        let requested_scope: AgentKeyScope = serde_json::from_value(json!({
            "actions":[arkret_wire::CapabilityActionId::EVENT_READ], "resources":[{"kind":"operation","operation":arkret_wire::CapabilityActionId::SELF_COMMITTED_EVENT_READ_SCAN_V1}]
        }))?;
        let digest = arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &agent_id,
            &controller.principal_id,
            &requested_scope,
        )?;
        let salt = GenesisSalt::new(base64url_encode([34; 32]))?;
        let assertion = arkret_signatures::agent::sign_agent_birth_anchor(
            &birth, &agent_id, controller, &salt, &digest,
        )?;
        let create = arkret_event_draft::bootstrap::build_owned_agent_genesis(
            arkret_event_draft::bootstrap::AgentPcrCreateEventInput {
                payload: arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
                    agent_id: agent_id.clone(),
                    governance_station_id: controller.station_id.clone(),
                    initial_resolution: arkret_models_identity::ResolutionCommitment {
                        did: did.clone(),
                        version_id: format!("synthetic-did-{head}"),
                        method_history_head: head,
                    },
                    genesis_salt: salt,
                    trust_domain: TrustDomainId::new("ak:trust_domain:server.local")?,
                    initial_join_rule: JoinRule::Closed,
                    initial_history_access: HistoryAccess::SinceJoin,
                    initial_discoverability: Discoverability::Secret,
                },
                executed_by: self.actor.clone(),
                created_at: at(3),
            },
            assertion,
        )?;
        let sign = |mut authored: AuthoredEvent| -> Result<Event> {
            let created_at = authored.created_at;
            arkret_sdk::signatures::sign_event(
                &mut authored,
                &self.signer,
                arkret_sdk::signatures::SignEventOptions::new().with_created_at(created_at),
            )?;
            Ok(authored.into_event())
        };
        let genesis_event = sign(create)?;
        let pcr = genesis_event.require_realm_id().unwrap().clone();
        let provision_event = sign(arkret_event_draft::bootstrap::build_agent_provision_intent(
            &controller.principal_id,
            &self.identity.principal_control_realm_id,
            &agent_id,
            &pcr,
            "assistant",
            &digest,
            HandleVisibility::Private,
            None,
            arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                controller_station_id: controller.station_id.clone(),
                created_at: at(3),
            },
        )?)?;
        let source_genesis = match &self.source_authorization.commit.authority_ref {
            StreamCommitAuthorityRef::GenesisOrChangeEvent(event) => event.clone(),
            _ => bail!("fixture controller source unexpectedly uses authority handoff"),
        };
        let provision = self.source_commit(
            provision_event,
            2,
            Some(self.source_authorization.commit.commit_id.clone()),
            source_genesis,
        )?;
        let genesis = self.source_commit(
            genesis_event.clone(),
            0,
            None,
            genesis_event.event_id.clone(),
        )?;
        let request = AgentProvisionRequestBody {
            agent_id: agent_id.clone(),
            did: arkret_wire::DidKey::new(did.as_str()).map_err(anyhow::Error::msg)?,
            principal_control_realm_id: pcr.clone(),
            slug: "assistant".to_owned(),
            requested_scope: requested_scope.clone(),
            provision_event: arkret_wire::EventAdmissionSubmission::new(provision.event.clone()),
            genesis_event: arkret_wire::EventAdmissionSubmission::new(genesis.event.clone()),
        };
        self.verify_provision(request, device_seed, device_id)?;
        let method = DidUrl::new(format!("{did}#runtime-key-1")).map_err(anyhow::Error::msg)?;
        let runtime_key = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
        let runtime_claim = arkret_signatures::agent::build_agent_runtime_key_claim(
            &runtime_key,
            account_id.clone(),
            controller.clone(),
            pcr.clone(),
            None,
            at(5),
            at(60),
        )?;
        arkret_signatures::agent::verify_agent_runtime_key_claim(&runtime_claim, at(5))?;
        let public_key = arkret_models_identity::AgentRuntimePublicKey {
            kty: NonEmptyString::new(runtime_claim.public_key.kty.clone())
                .map_err(anyhow::Error::msg)?,
            verification_method: method.clone(),
            algorithm: NonEmptyString::new(runtime_claim.public_key.algorithm.clone())
                .map_err(anyhow::Error::msg)?,
            key: runtime_claim.public_key.key.clone(),
        };
        use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
        use arkret_signatures::endpoint_auth::sign_endpoint_input;
        let anchor = &self.identity.endpoint_auth_bundle.bundle.generation_entries[0].certificate;
        let proposal = EndpointCapabilityProposal {
            account_id: controller.clone(),
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: anchor.anchor_device_id.clone(),
            endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
                agent_id: agent_id.clone(),
                key_id: arkret_wire::AgentKeyId::new("runtime-key-1")?,
                verification_method: method.clone(),
                signing_key: public_key.key.clone(),
                agent_key_scope_digest: arkret_wire::Hash::new(canonical::canonical_sha256(
                    &requested_scope,
                )?)?,
            },
            candidate_issued_at: at(5),
            not_before: at(5),
            expires_at: at(5) + jiff::SignedDuration::from_hours((30) * 24),
        };
        let proof = proposal.clone().with_candidate_pop(sign_endpoint_input(
            &proposal.signing_input()?,
            &runtime_key.to_bytes(),
        )?)?;
        let input = proof.issuer_signing_input(&proposal, at(5))?;
        let certificate = proof.finish(
            &proposal,
            at(5),
            &anchor.anchor_signing_key,
            sign_endpoint_input(&input, device_seed)?,
        )?;
        let authorize_payload = AgentKeyAuthorizePayload {
            endpoint_capability_certificate: Some(certificate),
            agent_id: agent_id.clone(),
            key_id: NonEmptyString::new("runtime-key-1").map_err(anyhow::Error::msg)?,
            verification_method: method,
            public_key,
            accountable_principal_id: controller.principal_id.clone(),
            agent_key_scope: requested_scope.clone(),
            audience: vec![controller.station_id.to_string()],
            issued_at: at(5),
            expires_at: Some(proposal.expires_at),
            expected_control_commit_id: genesis.commit.commit_id.clone(),
            supersedes: Default::default(),
            revocation_check_ref: None,
            runtime_attestation: None,
        };
        let authorize = arkret_event_draft::build_agent_key_authorize_intent(
            &authorize_payload,
            ScopeRef::Realm {
                realm_id: pcr.clone(),
            },
            ActorId::account(account_id.clone()),
            self.actor.clone(),
            pcr.event_id(),
            at(5),
        )?
        .author_with_digest_suite(DigestSuite::Sha256)?;
        let runtime_authorization = self.source_commit(
            sign(authorize)?,
            1,
            Some(genesis.commit.commit_id.clone()),
            genesis.event.event_id.clone(),
        )?;
        Ok(ManagedAgentFixture {
            did,
            account_id,
            principal_control_realm_id: pcr,
            provision,
            genesis,
            runtime_authorization,
            runtime_claim,
            requested_scope,
        })
    }
}
