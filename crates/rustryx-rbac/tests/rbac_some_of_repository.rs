//! `holds_some_of_repository`: whether a caller holds one action on at least something in a
//! repository. `can_see_repository` answers for any action at once, which is right for the
//! choice between 404 and 403 and wrong for a listing: a caller who may only read or write
//! there has nothing to browse. The rules are in `docs/rbac.md`.

// Tests may unwrap and expect: a panic is the failure signal there.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Env, builtin_principal, open_repo, principal, repo, selector_grant, view};
use rustryx_core::identity::{Action, Principal, ROLE_NX_DEVELOPER};
use rustryx_core::model::{RepoFormat, Repository};
use rustryx_core::ports::auth::RbacChecker;

async fn holds(env: &Env, who: &Principal, target: &Repository, action: Action) -> bool {
    env.rbac
        .holds_some_of_repository(who, target, action)
        .await
        .unwrap()
}

#[tokio::test]
async fn some_of_a_repository_is_held_through_the_action_asked_for_alone() {
    let env = Env::new();
    let reader = env
        .simple_role("reader", view("r", None), &[Action::Read])
        .await;
    let drop_box = env
        .simple_role("drop-box", view("r", None), &[Action::Write])
        .await;
    let reader = principal(&[(reader, "reader")]);
    let drop_box = principal(&[(drop_box, "drop-box")]);
    let target = repo("r", RepoFormat::Raw);
    assert!(holds(&env, &reader, &target, Action::Read).await);
    assert!(!holds(&env, &reader, &target, Action::Browse).await);
    assert!(holds(&env, &drop_box, &target, Action::Write).await);
    assert!(!holds(&env, &drop_box, &target, Action::Browse).await);
    // The question for any action says yes to both.
    for who in [&reader, &drop_box] {
        assert!(
            env.rbac
                .can_see_repository(who, "r", RepoFormat::Raw)
                .await
                .unwrap()
        );
    }
    let other = repo("other", RepoFormat::Raw);
    assert!(!holds(&env, &reader, &other, Action::Read).await);
    assert!(!holds(&env, &principal(&[]), &target, Action::Browse).await);
}

#[tokio::test]
async fn a_content_selector_holds_some_of_a_repository_whichever_paths_it_matches() {
    let env = Env::new();
    let selector = env.selector("docs", r#"path =~ "^/docs/.*""#).await;
    let role = env
        .simple_role("docs", selector_grant("r", selector), &[Action::Browse])
        .await;
    let user = principal(&[(role, "docs")]);
    let target = repo("r", RepoFormat::Raw);
    assert!(holds(&env, &user, &target, Action::Browse).await);
    assert!(!holds(&env, &user, &target, Action::Read).await);
    assert!(!holds(&env, &user, &repo("other", RepoFormat::Raw), Action::Browse).await);
}

#[tokio::test]
async fn must_not_hold_some_of_a_repository_beyond_the_token_scopes() {
    let env = Env::new();
    let developer = builtin_principal(ROLE_NX_DEVELOPER);
    let target = repo("a", RepoFormat::Maven2);
    assert!(holds(&env, &developer, &target, Action::Browse).await);
    let mut scoped = developer.clone();
    scoped.token_scopes = Some(vec!["repo:other:browse".into()]);
    assert!(!holds(&env, &scoped, &target, Action::Browse).await);
}

#[tokio::test]
async fn an_anonymous_caller_holds_some_of_an_open_repository_only() {
    let env = Env::new();
    let anonymous = Principal::anonymous();
    let open = open_repo("public", RepoFormat::Raw);
    assert!(holds(&env, &anonymous, &open, Action::Browse).await);
    assert!(!holds(&env, &anonymous, &open, Action::Write).await);
    let closed = repo("public", RepoFormat::Raw);
    assert!(!holds(&env, &anonymous, &closed, Action::Browse).await);
    env.rbac.anonymous_switch().set(false);
    assert!(!holds(&env, &anonymous, &open, Action::Browse).await);
}
