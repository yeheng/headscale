//! The user and policy statements against the original's own database.
//!
//! The harness ships a database the original wrote
//! (`rust/harness/seed/db.sqlite`). These tests read it as it is — a seed of
//! their own, so the original is never touched — and write to a second one, so
//! the round trip of a create, an update and a delete is proved against the
//! schema the original uses. `tests/support/seed.rs` answers the same seed on
//! SQLite and on PostgreSQL.

mod support;

use state_rs::DbError;
use state_rs::db::{Args, policy, users};
use state_rs::types::User;
use support::seed::{Access, seed};

/// A local user, as the original's API asks for one.
fn a_user(name: &str) -> User {
    User {
        id: 0,
        created_at: None,
        updated_at: None,
        deleted_at: None,
        name: name.to_owned(),
        display_name: String::new(),
        email: String::new(),
        provider_identifier: None,
        provider: String::new(),
        profile_pic_url: String::new(),
    }
}

#[tokio::test]
async fn the_seed_holds_the_users_the_original_wrote() {
    let db = seed("read", Access::ReadOnly).await;
    let mut ex = db.executor();

    let all = users::list_users(&mut ex, &users::UserFilter::default())
        .await
        .expect("the users to be read");
    assert_eq!(all.len(), 2);

    let alice = users::get_user_by_name(&mut ex, "alice")
        .await
        .expect("alice to be there");
    assert_eq!(alice.id, 1);
    assert_eq!(alice.name, "alice");
    assert_eq!(alice.display_name, "");
    assert_eq!(alice.email, "");
    assert!(alice.provider_identifier.is_none());
    assert!(!alice.from_identity_provider());

    let bob = users::get_user_by_id(&mut ex, 2)
        .await
        .expect("bob to be there");
    assert_eq!(bob.name, "bob");

    // The seed holds no user of an identity provider.
    assert_eq!(
        users::get_user_by_oidc_identifier(&mut ex, "https://example.com/1")
            .await
            .unwrap_err(),
        DbError::UserNotFound
    );
}

#[tokio::test]
async fn a_user_that_is_not_there_is_refused() {
    let db = seed("missing", Access::ReadOnly).await;
    let mut ex = db.executor();

    assert_eq!(
        users::get_user_by_name(&mut ex, "nobody")
            .await
            .unwrap_err(),
        DbError::UserNotFound
    );
    assert_eq!(
        users::get_user_by_id(&mut ex, 99).await.unwrap_err(),
        DbError::UserNotFound
    );
}

#[tokio::test]
async fn the_seed_holds_one_node_and_three_credentials() {
    let db = seed("contents", Access::ReadOnly).await;
    let mut ex = db.executor();

    // The seed holds three credentials: alice's pre-auth key, a tagged one
    // and an API key.
    let rows = db
        .fetch_all("SELECT id FROM credentials", Args::new())
        .await
        .expect("the credentials to be read");
    assert_eq!(rows.len(), 3);

    let contents = users::user_contents(&mut ex, 1, false)
        .await
        .expect("alice's contents to be read");

    assert_eq!(contents.user.name, "alice");
    assert_eq!(contents.nodes.len(), 1);
    assert_eq!(contents.nodes[0].id, 1);
    assert_eq!(contents.nodes[0].hostname, "fake-1");
    assert_eq!(contents.nodes[0].user_id, Some(1));

    // The tagged key belongs to its tags, so it is not alice's: the seed's
    // tagged key has no user at all, and alice's own key is untagged.
    assert_eq!(contents.auth_keys, vec![1]);
    assert_eq!(contents.api_keys, Vec::<i64>::new());

    // A user that is not there has no contents.
    assert_eq!(
        users::user_contents(&mut ex, 99, false).await.unwrap_err(),
        DbError::UserNotFound
    );
}

#[tokio::test]
async fn an_empty_id_list_answers_an_empty_list_without_a_query() {
    let db = seed("empty-ids", Access::ReadOnly).await;

    // The database is closed, so a query would fail: the empty list answers
    // without one.
    db.close().await;
    let mut ex = db.executor();

    let found = users::get_users_by_ids(&mut ex, &[])
        .await
        .expect("the empty list to be answered");
    assert_eq!(found, Vec::<User>::new());
}

#[tokio::test]
async fn a_text_that_another_user_holds_is_refused() {
    let db = seed("texts", Access::ReadOnly).await;
    let mut ex = db.executor();

    // The name of alice is taken, in any case.
    assert_eq!(
        users::check_local_user_texts(&mut ex, 0, "ALICE", "")
            .await
            .unwrap_err(),
        DbError::UserNameTaken
    );
    // The name of a user is not taken by itself.
    assert_eq!(
        users::check_local_user_texts(&mut ex, 1, "alice", "")
            .await
            .unwrap(),
        ()
    );
    // An empty text is not checked.
    assert_eq!(
        users::check_local_user_texts(&mut ex, 0, "", "")
            .await
            .unwrap(),
        ()
    );
}

#[tokio::test]
async fn a_user_is_created_updated_renamed_and_deleted() {
    let db = seed("write", Access::ReadWrite).await;
    let mut ex = db.executor();

    // A new user gets an id of its own, and the timestamps gorm sets.
    let id = users::create_user(&mut ex, &a_user("carol"))
        .await
        .expect("the user to be created");
    assert!(id > 2);

    let carol = users::get_user_by_id(&mut ex, id)
        .await
        .expect("carol to be there");
    assert_eq!(carol.name, "carol");
    assert!(carol.created_at.is_some());
    assert!(carol.updated_at.is_some());

    let all = users::list_users(&mut ex, &users::UserFilter::default())
        .await
        .expect("the users to be read");
    assert_eq!(all.len(), 3);

    // A filter that names the user reads it alone.
    let filtered = users::list_users(
        &mut ex,
        &users::UserFilter {
            name: "carol".to_owned(),
            ..users::UserFilter::default()
        },
    )
    .await
    .expect("the users to be filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, id);

    // The update writes every column, so a cleared field is written too.
    let mut updated = carol.clone();
    updated.display_name = "Carol".to_owned();
    updated.email = String::new();
    assert_eq!(
        users::update_user(&mut ex, &updated)
            .await
            .expect("the write"),
        1
    );
    let carol = users::get_user_by_id(&mut ex, id)
        .await
        .expect("carol to be there");
    assert_eq!(carol.display_name, "Carol");

    // A rename writes the name.
    users::rename_user(&mut ex, id, "caroline")
        .await
        .expect("the rename");
    assert_eq!(
        users::get_user_by_id(&mut ex, id)
            .await
            .expect("caroline to be there")
            .name,
        "caroline"
    );

    // A name the original refuses is refused.
    assert_eq!(
        users::rename_user(&mut ex, id, "1caroline")
            .await
            .unwrap_err(),
        DbError::UsernameMustStartLetter
    );

    // The soft delete hides the user from every read.
    assert_eq!(
        users::soft_delete_user(&mut ex, id)
            .await
            .expect("the delete"),
        1
    );
    assert_eq!(
        users::get_user_by_id(&mut ex, id).await.unwrap_err(),
        DbError::UserNotFound
    );
    let all = users::list_users(&mut ex, &users::UserFilter::default())
        .await
        .expect("the users to be read");
    assert_eq!(all.len(), 2);
}

#[tokio::test]
async fn the_contents_of_a_user_are_removed_with_it() {
    let db = seed("destroy", Access::ReadWrite).await;
    let mut ex = db.executor();

    let contents = users::user_contents(&mut ex, 1, false)
        .await
        .expect("alice's contents to be read");
    assert_eq!(contents.nodes.len(), 1);
    assert_eq!(contents.auth_keys, vec![1]);

    users::destroy_user_contents(&mut ex, &contents)
        .await
        .expect("the contents to be destroyed");

    assert_eq!(
        users::get_user_by_id(&mut ex, 1).await.unwrap_err(),
        DbError::UserNotFound
    );

    let rows = db
        .fetch_all("SELECT id FROM nodes", Args::new())
        .await
        .expect("the nodes to be read");
    assert_eq!(rows.len(), 0);

    // The tagged key and the API key are not alice's, so they stay.
    let rows = db
        .fetch_all("SELECT id FROM credentials", Args::new())
        .await
        .expect("the credentials to be read");
    assert_eq!(rows.len(), 2);
}

#[tokio::test]
async fn the_policy_is_read_and_replaced() {
    let db = seed("policy", Access::ReadWrite).await;
    let mut ex = db.executor();

    // The seed holds no policy.
    assert_eq!(
        policy::get_policy(&mut ex).await.unwrap_err(),
        DbError::PolicyNotFound
    );
    assert_eq!(policy::policy_data(&mut ex).await.expect("the data"), None);

    let written = policy::set_policy(&db, "{\"acls\": []}")
        .await
        .expect("the policy to be written");
    assert!(written.id > 0);
    assert_eq!(written.data, "{\"acls\": []}");

    let read = policy::get_policy(&mut ex).await.expect("the policy");
    assert_eq!(read.id, written.id);
    assert_eq!(read.data, "{\"acls\": []}");
    assert_eq!(
        policy::policy_data(&mut ex).await.expect("the data"),
        Some("{\"acls\": []}".to_owned())
    );

    // A second policy replaces the first: only the newest row is kept.
    let second = policy::set_policy(&db, "{\"acls\": [{}]}")
        .await
        .expect("the policy to be written");
    assert!(second.id > written.id);

    let rows = db
        .fetch_all("SELECT id FROM policies", Args::new())
        .await
        .expect("the policies to be read");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        policy::policy_data(&mut ex).await.expect("the data"),
        Some("{\"acls\": [{}]}".to_owned())
    );
}
