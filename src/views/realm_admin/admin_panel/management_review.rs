//! Request, inspect and decide an original management review without committing
//! the candidate before approval. Recovery material exists only in this process.
use std::cell::RefCell;
use std::rc::Rc;

use arkret_sdk::{ManagementOperation, ManagementReviewDecision, ManagementReviewStatus, RealmId};
use glory::{Cage, Scope};
use zeroize::Zeroizing;

use crate::presentation::{InksonContext, View};
use crate::transport::management_review::{
    self as transport, FrozenReview, PreparedDecision, PreparedReview,
};
use crate::views::settings::widgets::*;
mod model;

#[derive(Clone, Default)]
enum ReviewNotice {
    #[default]
    Empty,
    Message(&'static str),
    Submitted {
        event: String,
        commit: String,
    },
    Outcome(ManagementReviewStatus),
}

impl ReviewNotice {
    fn localized(&self, context: &InksonContext) -> String {
        match self {
            Self::Empty => String::new(),
            Self::Message(key) => context.tr(key),
            Self::Submitted { event, commit } => crate::i18n::substitute_args(
                context.tr("realm.review.submitted"),
                &[("event", event.clone()), ("commit", commit.clone())],
            ),
            Self::Outcome(status) => crate::i18n::substitute_args(
                context.tr("realm.review.outcome"),
                &[("status", review_status(context, status))],
            ),
        }
    }
}

fn review_status(context: &InksonContext, status: &ManagementReviewStatus) -> String {
    context.tr(match status {
        ManagementReviewStatus::Pending => "realm.review.pending",
        ManagementReviewStatus::Approved => "realm.review.approved",
        ManagementReviewStatus::Rejected => "realm.review.rejected",
        ManagementReviewStatus::Cancelled => "realm.review.cancelled",
        ManagementReviewStatus::Expired => "realm.review.expired",
        ManagementReviewStatus::Consumed => "realm.review.consumed",
        ManagementReviewStatus::Superseded => "realm.review.superseded",
    })
}

fn retry_decision_action(
    context: Rc<InksonContext>,
    retained: glory::Bond<bool>,
    enabled: glory::Bond<bool>,
    retry: impl FnMut() + 'static,
) -> View {
    let retry = Rc::new(RefCell::new(retry));
    reactive(retained, move |scope, retained| {
        if !retained {
            return empty();
        }
        let retry = retry.clone();
        action(
            scope,
            context.clone(),
            "management-review-retry-decision",
            "realm.review.retry",
            "secondary",
            enabled,
            move || (retry.borrow_mut())(),
        )
    })
}

fn fresh_decision_controls(
    state: ReviewPage,
    retained: glory::Bond<bool>,
    enabled: glory::Bond<bool>,
) -> View {
    reactive(retained, move |scope, retained| {
        if retained {
            return empty();
        }
        let context = state.context.clone();
        let recovery = state.recovery;
        let value = scope.bond(move || recovery.get().as_str().to_owned());
        let approve = state.clone();
        let reject = state.clone();
        stack(
            "management-review-new-decision-controls",
            vec![
                Box::new(
                    sapid::field("management-review-recovery-key")
                        .unstyled()
                        .class("field")
                        .label(context.translated(scope, "realm.review.recovery_key"))
                        .control(move |field| {
                            sapid::password_input()
                                .unstyled()
                                .field(field)
                                .value(value)
                                .on_value_change(move |next| {
                                    recovery.revise(|value| {
                                        *value = Zeroizing::new(next);
                                    })
                                })
                        }),
                ),
                input(
                    scope,
                    context.clone(),
                    "management-review-root-generation",
                    "realm.review.root_generation",
                    state.root_generation,
                    true,
                ),
                action(
                    scope,
                    context.clone(),
                    "management-review-approve",
                    "realm.review.approve",
                    "primary",
                    enabled,
                    move || approve.approve(),
                ),
                action(
                    scope,
                    context,
                    "management-review-reject",
                    "realm.review.reject",
                    "destructive",
                    enabled,
                    move || reject.reject(),
                ),
            ],
        )
    })
}

fn drive<F, Fut>(
    owner: glory::ui::WeakScope,
    context: Rc<InksonContext>,
    token: String,
    busy: Cage<bool>,
    status: Cage<ReviewNotice>,
    loaded: Cage<Option<FrozenReview>>,
    task: F,
) where
    F: FnOnce(arkret_sdk::http_client::Client) -> Fut + 'static,
    Fut: std::future::Future<Output = anyhow::Result<FrozenReview>> + 'static,
{
    if busy.get() {
        return;
    }
    let generation = context.session_generation.get();
    let Some(account) = context.active_account.get().map(|v| v.authority) else {
        status.revise(|value| {
            *value = ReviewNotice::Message("realm.review.sign_in");
        });
        return;
    };
    busy.revise(|value| {
        *value = true;
    });
    status.revise(|value| {
        *value = ReviewNotice::Message("realm.review.checking");
    });
    if let Some(scope) = owner.upgrade() {
        spawn(&scope, async move {
            let base = context.base_url.get();
            let result = crate::transport::auth::with_authed_sdk_client(&base, token, task).await;
            // A response from the previous Account/Device must never become this
            // component's selected request, even when its network call completed.
            if transport::check_session(&account, generation).is_err() {
                return;
            }
            match result {
                Ok(review) => {
                    status.revise(|value| {
                        *value = if let Some(commit) = &review.accepted_commit {
                            ReviewNotice::Submitted {
                                event: commit.event_ref.to_string(),
                                commit: commit.commit_id.to_string(),
                            }
                        } else {
                            ReviewNotice::Outcome(review.outcome.status)
                        };
                    });
                    loaded.revise(|value| {
                        *value = Some(review);
                    });
                }
                Err(_) => status.revise(|value| {
                    *value = ReviewNotice::Message("realm.review.unavailable");
                }),
            }
            busy.revise(|value| {
                *value = false;
            });
        });
    };
}

#[derive(Clone)]
struct ReviewPage {
    context: Rc<InksonContext>,
    owner: glory::ui::WeakScope,
    realm: String,
    principal: Cage<String>,
    station: Cage<String>,
    operation: Cage<String>,
    loaded: Cage<Option<FrozenReview>>,
    retained_request: Cage<Option<PreparedReview>>,
    retained_decision: Cage<Option<PreparedDecision>>,
    shared: Cage<String>,
    recovery: Cage<Zeroizing<String>>,
    root_generation: Cage<String>,
    confirmed: Cage<bool>,
    status: Cage<ReviewNotice>,
    busy: Cage<bool>,
}
impl ReviewPage {
    #[allow(unused_variables)]
    fn request(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let principal = self.principal;
        let station = self.station;
        let operation = self.operation;
        let loaded = self.loaded;
        let retained_request = self.retained_request;
        let retained_decision = self.retained_decision;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = {
            let realm_id = realm_id.clone();
            move |_| {
                let parsed = RealmId::new(realm_id.clone()).ok().and_then(|realm| {
                    model::agent_account(&principal.get(), &station.get())
                        .ok()
                        .map(|agent| (realm, agent))
                });
                let Some((realm, agent)) = parsed else {
                    status.revise(|value| {
                        *value = ReviewNotice::Message("realm.review.invalid_account");
                    });
                    return;
                };
                let op = if operation.get() == "join" {
                    ManagementOperation::Join
                } else {
                    ManagementOperation::Publish
                };
                confirmed.revise(|value| {
                    *value = false;
                });
                let retained = retained_request.get();
                drive(
                    owner.clone(),
                    context.clone(),
                    token.get(),
                    busy,
                    status,
                    loaded,
                    move |http| async move {
                        let result = transport::freeze_and_request(
                            &http,
                            realm,
                            agent,
                            op,
                            retained,
                            move |prepared| {
                                retained_request.revise(|value| {
                                    *value = Some(prepared);
                                })
                            },
                        )
                        .await?;
                        retained_request.revise(|value| {
                            *value = None;
                        });
                        retained_decision.revise(|value| {
                            *value = None;
                        });
                        Ok(result)
                    },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn load(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let shared = self.shared;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = {
            let realm_id = realm_id.clone();
            move |_| {
                let parsed = RealmId::new(realm_id.clone()).ok().and_then(|realm| {
                    model::parse_request(&shared.get(), &realm)
                        .ok()
                        .map(|request| (realm, request))
                });
                let Some((realm, request)) = parsed else {
                    status.revise(|value| {
                        *value = ReviewNotice::Message("realm.review.invalid_request");
                    });
                    return;
                };
                confirmed.revise(|value| {
                    *value = false;
                });
                drive(
                    owner.clone(),
                    context.clone(),
                    token.get(),
                    busy,
                    status,
                    loaded,
                    move |http| async move { transport::load(&http, request, &realm).await },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn refresh(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = {
            let realm_id = realm_id.clone();
            move |_| {
                if let Some(review) = loaded.get() {
                    let Ok(realm) = RealmId::new(realm_id.clone()) else {
                        return;
                    };
                    confirmed.revise(|value| {
                        *value = false;
                    });
                    drive(
                        owner.clone(),
                        context.clone(),
                        token.get(),
                        busy,
                        status,
                        loaded,
                        move |http| async move { transport::load(&http, review.request, &realm).await },
                    );
                }
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn retry(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let retained_decision = self.retained_decision;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let Some(prepared) = self.retained_decision.get() else {
            return;
        };
        let action = move |_| {
            if let Some(review) = loaded.get() {
                let prepared = prepared.clone();
                confirmed.revise(|value| {
                    *value = false;
                });
                drive(
                    owner.clone(),
                    context.clone(),
                    token.get(),
                    busy,
                    status,
                    loaded,
                    move |http| async move {
                        let outcome = transport::retry_decision(&http, &review, &prepared).await?;
                        retained_decision.revise(|value| {
                            *value = None;
                        });
                        Ok(FrozenReview { outcome, ..review })
                    },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn approve(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let retained_decision = self.retained_decision;
        let recovery = self.recovery;
        let root_generation = self.root_generation;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = move |_| {
            let Some(review) = loaded.get() else {
                return;
            };
            let mut key = None;
            recovery.revise(|value| key = Some(std::mem::take(value)));
            let key = key.unwrap_or_default();
            let Ok(generation) = root_generation.get().parse::<u64>() else {
                status.revise(|value| {
                    *value = ReviewNotice::Message("realm.review.invalid_generation");
                });
                return;
            };
            confirmed.revise(|value| {
                *value = false;
            });
            drive(
                owner.clone(),
                context.clone(),
                token.get(),
                busy,
                status,
                loaded,
                move |http| async move {
                    let outcome = transport::approve(
                        &http,
                        &review,
                        key,
                        generation,
                        None,
                        move |prepared| {
                            retained_decision.revise(|value| {
                                *value = Some(prepared);
                            })
                        },
                    )
                    .await?;
                    retained_decision.revise(|value| {
                        *value = None;
                    });
                    Ok(FrozenReview { outcome, ..review })
                },
            );
        };
        action(());
    }
    #[allow(unused_variables)]
    fn reject(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let retained_decision = self.retained_decision;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = move |_| {
            if let Some(review) = loaded.get() {
                confirmed.revise(|value| {
                    *value = false;
                });
                drive(
                    owner.clone(),
                    context.clone(),
                    token.get(),
                    busy,
                    status,
                    loaded,
                    move |http| async move {
                        let outcome = transport::decide_without_approval(
                            &http,
                            &review,
                            ManagementReviewDecision::Reject,
                            None,
                            move |prepared| {
                                retained_decision.revise(|value| {
                                    *value = Some(prepared);
                                })
                            },
                        )
                        .await?;
                        retained_decision.revise(|value| {
                            *value = None;
                        });
                        Ok(FrozenReview { outcome, ..review })
                    },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn cancel(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let retained_decision = self.retained_decision;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = move |_| {
            if let Some(review) = loaded.get() {
                confirmed.revise(|value| {
                    *value = false;
                });
                drive(
                    owner.clone(),
                    context.clone(),
                    token.get(),
                    busy,
                    status,
                    loaded,
                    move |http| async move {
                        let outcome = transport::decide_without_approval(
                            &http,
                            &review,
                            ManagementReviewDecision::Cancel,
                            None,
                            move |prepared| {
                                retained_decision.revise(|value| {
                                    *value = Some(prepared);
                                })
                            },
                        )
                        .await?;
                        retained_decision.revise(|value| {
                            *value = None;
                        });
                        Ok(FrozenReview { outcome, ..review })
                    },
                );
            }
        };
        action(());
    }
    #[allow(unused_variables)]
    fn submit(&self) {
        let context = self.context.clone();
        let owner = self.owner.clone();
        let token = context.token;
        let realm_id = self.realm.clone();
        let loaded = self.loaded;
        let confirmed = self.confirmed;
        let status = self.status;
        let busy = self.busy;
        let action = {
            let realm_id = realm_id.clone();
            move |_| {
                if let Some(review) = loaded.get() {
                    let Ok(realm) = RealmId::new(realm_id.clone()) else {
                        return;
                    };
                    confirmed.revise(|value| {
                        *value = false;
                    });
                    drive(
                        owner.clone(),
                        context.clone(),
                        token.get(),
                        busy,
                        status,
                        loaded,
                        move |http| async move {
                            let result = transport::submit_approved(&http, &review).await?;
                            anyhow::ensure!(
                                result.is_committed(),
                                "Original reviewed Event is not committed"
                            );
                            let mut next = transport::load(&http, review.request, &realm).await?;
                            anyhow::ensure!(
                                next.outcome.status == ManagementReviewStatus::Consumed,
                                "Business commit did not consume the review"
                            );
                            next.accepted_commit = result.commit;
                            Ok(next)
                        },
                    );
                }
            }
        };
        action(());
    }
}

pub(super) fn page(scope: &Scope, context: Rc<InksonContext>, realm: String) -> View {
    let station = context
        .active_account
        .get()
        .map(|account| account.authority.station_id.to_string())
        .unwrap_or_default();
    let state = ReviewPage {
        context: context.clone(),
        owner: scope.downgrade(),
        realm,
        principal: scope.cage(String::new()),
        station: scope.cage(station),
        operation: scope.cage("join".into()),
        loaded: scope.cage(None),
        retained_request: scope.cage(None),
        retained_decision: scope.cage(None),
        shared: scope.cage(String::new()),
        recovery: scope.cage(Zeroizing::new(String::new())),
        root_generation: scope.cage("0".into()),
        confirmed: scope.cage(false),
        status: scope.cage(ReviewNotice::Empty),
        busy: scope.cage(false),
    };
    let reset = state.clone();
    scope.effect(move || {
        let _ = reset.context.session_generation.get();
        reset.loaded.revise(|value| {
            *value = None;
        });
        reset.retained_request.revise(|value| {
            *value = None;
        });
        reset.retained_decision.revise(|value| {
            *value = None;
        });
        reset.recovery.revise(|value| {
            *value = Zeroizing::new(String::new());
        });
        reset.confirmed.revise(|value| {
            *value = false;
        });
    });
    let principal = state.principal;
    let station = state.station;
    let operation = state.operation;
    let shared = state.shared;
    let loaded = state.loaded;
    let confirmed = state.confirmed;
    let busy = state.busy;
    let retained = state.retained_request;
    let decision = state.retained_decision;
    let editable =
        scope.bond(move || !busy.get() && retained.get().is_none() && decision.get().is_none());
    let request = state.clone();
    let load = state.clone();
    let details_state = state.clone();
    let details = reactive(loaded, move |scope, review| {
        let Some(review) = review else {
            return empty();
        };
        let context = details_state.context.clone();
        let state = details_state.clone();
        let refresh = state.clone();
        let retry = state.clone();
        let cancel = state.clone();
        let submit = state.clone();
        let is_requester = review.request.requester_actor_id
            == arkret_sdk::ActorId::account(review.account.clone());
        let pending = review.outcome.status == ManagementReviewStatus::Pending;
        let approved = matches!(
            review.outcome.status,
            ManagementReviewStatus::Approved | ManagementReviewStatus::Consumed
        );
        let enabled =
            scope.bond(move || !busy.get() && confirmed.get() && decision.get().is_none());
        let mut children = Vec::new();
        if let Ok((event, beneficiary)) = transport::candidate(&review.request) {
            children.push(line(
                "management-review-frozen-candidate metric-grid",
                vec![
                    card(
                        scope,
                        context.clone(),
                        "realm.review.proposal",
                        vec![plain(event.event_id.to_string())],
                    ),
                    card(
                        scope,
                        context.clone(),
                        "realm.review.producer",
                        vec![plain(event.actor_id.to_string())],
                    ),
                    card(
                        scope,
                        context.clone(),
                        match &beneficiary {
                            None => "realm.review.ghost",
                            Some(arkret_sdk::ActorId::Realm { .. }) => "applets.managed_member",
                            _ => "realm.review.agent_account",
                        },
                        vec![plain(match beneficiary {
                            Some(actor) => actor
                                .as_account_id()
                                .map(ToString::to_string)
                                .unwrap_or_else(|| actor.to_string()),
                            None => {
                                arkret_wire::GhostId::from_event_id(&event.event_id).to_string()
                            }
                        })],
                    ),
                    card(
                        scope,
                        context.clone(),
                        "realm.review.target_digest",
                        vec![plain(review.outcome.target_digest.to_string())],
                    ),
                    card(
                        scope,
                        context.clone(),
                        "realm.review.status_expiry",
                        vec![plain(format!(
                            "{} / {}",
                            review_status(&context, &review.outcome.status),
                            review.outcome.expires_at.to_rfc3339()
                        ))],
                    ),
                ],
            ));
        }
        let shareable = serde_json::to_string_pretty(&review.request).unwrap_or_default();
        children.push(Box::new(
            sapid::field("management-review-share-json")
                .unstyled()
                .class("field")
                .label(context.translated(scope, "realm.review.share_request"))
                .control(move |field| {
                    sapid::text_field()
                        .unstyled()
                        .field(field)
                        .multiline(true)
                        .readonly(true)
                        .value(shareable.clone())
                }),
        ));
        children.push(toggle(
            scope,
            context.clone(),
            "management-review-confirm",
            "realm.review.confirm",
            confirmed,
            scope.bond(move || !busy.get()),
            move |next| {
                confirmed.revise(|value| {
                    *value = next;
                })
            },
        ));
        children.push(action(
            scope,
            context.clone(),
            "management-review-refresh",
            "realm.review.refresh",
            "secondary",
            scope.bond(move || !busy.get()),
            move || refresh.refresh(),
        ));
        children.push(retry_decision_action(
            context.clone(),
            scope.bond(move || decision.get().is_some()),
            scope.bond(move || !busy.get() && confirmed.get() && decision.get().is_some()),
            move || retry.retry(),
        ));
        if pending && !is_requester {
            children.push(fresh_decision_controls(
                state.clone(),
                scope.bond(move || decision.get().is_some()),
                enabled,
            ));
        }
        if pending && is_requester {
            children.push(action(
                scope,
                context.clone(),
                "management-review-cancel",
                "realm.review.cancel",
                "secondary",
                enabled,
                move || cancel.cancel(),
            ));
        }
        if approved
            && transport::is_submitter(
                &review.request,
                &review.account,
                &review.outcome.approval_signatures,
            )
            && review.request.configuration_ref.is_none()
        {
            children.push(action(
                scope,
                context.clone(),
                "management-review-submit",
                "realm.review.submit",
                "primary",
                enabled,
                move || submit.submit(),
            ));
        }
        stack("management-review-selected", children)
    });
    let notice = state.status;
    let notice_context = context.clone();
    let notice = scope.bond(move || notice.get().localized(&notice_context));
    card_with_help(
        scope,
        context.clone(),
        "realm.review.title",
        &context.tr("realm.review.help"),
        vec![
            field(
                scope,
                context.clone(),
                "management-review-principal",
                "realm.review.principal",
                principal,
                editable,
                false,
                move |next| {
                    principal.revise(|value| {
                        *value = next;
                    });
                    loaded.revise(|value| {
                        *value = None;
                    });
                    confirmed.revise(|value| {
                        *value = false;
                    });
                },
            ),
            field(
                scope,
                context.clone(),
                "management-review-station",
                "realm.review.station",
                station,
                editable,
                false,
                move |next| {
                    station.revise(|value| {
                        *value = next;
                    });
                    loaded.revise(|value| {
                        *value = None;
                    });
                    confirmed.revise(|value| {
                        *value = false;
                    });
                },
            ),
            choice(
                scope,
                context.clone(),
                "management-review-operation",
                "realm.review.operation",
                operation,
                vec![
                    ("join".into(), context.tr("realm.review.join")),
                    ("publish".into(), context.tr("realm.review.publish")),
                ],
                editable,
                move |next| {
                    operation.revise(|value| {
                        *value = next;
                    });
                    loaded.revise(|value| {
                        *value = None;
                    });
                    confirmed.revise(|value| {
                        *value = false;
                    });
                },
            ),
            action(
                scope,
                context.clone(),
                "management-review-request",
                "realm.review.request",
                "primary",
                scope.bond(move || !busy.get() && decision.get().is_none()),
                move || request.request(),
            ),
            field(
                scope,
                context.clone(),
                "management-review-request-json",
                "realm.review.request_json",
                shared,
                editable,
                true,
                move |next| {
                    shared.revise(|value| {
                        *value = next;
                    });
                    loaded.revise(|value| {
                        *value = None;
                    });
                    confirmed.revise(|value| {
                        *value = false;
                    });
                },
            ),
            action(
                scope,
                context.clone(),
                "management-review-load",
                "realm.review.load",
                "secondary",
                editable,
                move || load.load(),
            ),
            details,
            status(notice),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes_with_class(app: &glory::ui::App, class: &str) -> Vec<glory::render::NodeId> {
        let tree = app.tree();
        let mut pending = tree.roots().to_vec();
        let mut found = Vec::new();
        while let Some(id) = pending.pop() {
            let node = tree.node(id).unwrap();
            pending.extend(node.children.iter().copied());
            if node
                .descriptor
                .view()
                .classes
                .iter()
                .any(|found| found == class)
            {
                found.push(id);
            }
        }
        found
    }

    fn retry_nodes(app: &glory::ui::App) -> Vec<glory::render::NodeId> {
        nodes_with_class(app, "management-review-retry-decision")
    }

    fn retry_enabled(app: &glory::ui::App, id: glory::render::NodeId) -> bool {
        let tree = app.tree();
        let glory::render::Props::Button(button) = tree.node(id).unwrap().descriptor.view().props
        else {
            panic!("actual retry Button required")
        };
        button.enabled
    }

    #[test]
    fn retry_action_requires_a_retained_original_decision() {
        let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
        let scope = app.scope();
        let retained = scope.cage(false);
        let enabled = scope.cage(false);
        app.mount(retry_decision_action(
            context,
            scope.bond(move || retained.get()),
            scope.bond(move || enabled.get()),
            || {},
        ))
        .unwrap();
        app.flush().unwrap();
        assert!(
            retry_nodes(&app).is_empty(),
            "there is no original decision to retry"
        );
        for _ in 0..4 {
            retained.revise(|value| *value = true);
            app.flush().unwrap();
            let nodes = retry_nodes(&app);
            assert_eq!(nodes.len(), 1);
            let old = nodes[0];
            assert!(
                !retry_enabled(&app, old),
                "a retained decision still needs explicit confirmation"
            );
            enabled.revise(|value| *value = true);
            app.flush().unwrap();
            assert!(retry_enabled(&app, old));
            retained.revise(|value| *value = false);
            app.flush().unwrap();
            assert!(retry_nodes(&app).is_empty());
            assert!(
                app.tree().node(old).is_err(),
                "retired original decisions have no live action node"
            );
            enabled.revise(|value| *value = false);
        }
    }

    #[test]
    fn retained_decision_retires_the_fresh_approval_form() {
        let (app, context, _directory) = crate::views::settings::restored_surface_tests::harness();
        let scope = app.scope();
        let retained = scope.cage(false);
        let confirmed = scope.cage(true);
        let busy = scope.cage(false);
        let state = ReviewPage {
            context: context.clone(),
            owner: scope.downgrade(),
            realm: "ak:realm:AeEFmfOZxsx5kLi2kpOJu8m7TFXZ_G8E4019rUp4wmT6".into(),
            principal: scope.cage(String::new()),
            station: scope.cage(String::new()),
            operation: scope.cage("join".into()),
            loaded: scope.cage(None),
            retained_request: scope.cage(None),
            retained_decision: scope.cage(None),
            shared: scope.cage(String::new()),
            recovery: scope.cage(Zeroizing::new(String::new())),
            root_generation: scope.cage("0".into()),
            confirmed,
            status: scope.cage(ReviewNotice::Empty),
            busy,
        };
        app.mount(stack(
            "review-decision-test",
            vec![
                fresh_decision_controls(
                    state,
                    scope.bond(move || retained.get()),
                    scope.bond(move || !busy.get() && confirmed.get() && !retained.get()),
                ),
                retry_decision_action(
                    context,
                    scope.bond(move || retained.get()),
                    scope.bond(move || !busy.get() && confirmed.get()),
                    || {},
                ),
            ],
        ))
        .unwrap();
        app.flush().unwrap();
        for _ in 0..4 {
            assert_eq!(nodes_with_class(&app, "management-review-approve").len(), 1);
            assert_eq!(nodes_with_class(&app, "management-review-reject").len(), 1);
            assert!(retry_nodes(&app).is_empty());
            let old = nodes_with_class(&app, "management-review-new-decision-controls")[0];
            let old_approve = nodes_with_class(&app, "management-review-approve")[0];
            let old_reject = nodes_with_class(&app, "management-review-reject")[0];
            retained.revise(|value| *value = true);
            confirmed.revise(|value| *value = false);
            app.flush().unwrap();
            assert_eq!(
                nodes_with_class(&app, "management-review-approve").len(),
                0,
                "an original decision awaiting reconciliation cannot offer another approval"
            );
            assert!(nodes_with_class(&app, "management-review-reject").is_empty());
            assert!(nodes_with_class(&app, "management-review-new-decision-controls").is_empty());
            for id in [old, old_approve, old_reject] {
                assert!(
                    app.tree().node(id).is_err(),
                    "old signing controls must retire"
                );
            }
            let retry = retry_nodes(&app);
            assert_eq!(retry.len(), 1);
            assert!(!retry_enabled(&app, retry[0]));
            confirmed.revise(|value| *value = true);
            app.flush().unwrap();
            assert!(
                retry_enabled(&app, retry[0]),
                "only the original decision can be retried"
            );
            retained.revise(|value| *value = false);
            app.flush().unwrap();
        }
    }
}
