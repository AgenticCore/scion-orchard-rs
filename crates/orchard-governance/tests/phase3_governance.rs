use std::collections::BTreeMap;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::keys::KeySigner;
use orchard_core::registry::append_key_event;
use orchard_core::store::Store;
use orchard_governance::actors::{
    actor_add, actor_define, actor_off, grant_check, grant_end, grant_give, load_actors_state,
    sign_decide, sign_list,
};
use orchard_governance::hidden::{
    hide_content, hold_end, hold_list, hold_set, load_gray, purge_agree, purge_ask,
};
use orchard_governance::people::{
    builder_add, builder_set_off, hr_fact_add, load_people_state, persona_set, personas_list,
    team_add, team_member,
};
use orchard_governance::register::{
    load_register_state, register_add_folder, register_deny, register_pick, register_review,
    register_undeny,
};
use orchard_governance::register_of;
use orchard_governance::rights::{
    access_check, access_set, restricted_add, restricted_list, restricted_remove, rights_state,
};
use orchard_governance::shares::{load_shares, share_confirm, share_end, share_give, share_pass};

#[allow(clippy::too_many_arguments)]
fn add_key(
    store: &Store,
    owner: &KeySigner,
    k: &KeySigner,
    name: &str,
    person: &str,
    kind: &str,
    roles: &[&str],
    time: i64,
) {
    let mut body = BTreeMap::new();
    body.insert("key".to_string(), Value::Bytes(k.public_key.to_vec()));
    body.insert("name".to_string(), Value::Text(name.to_string()));
    body.insert("person".to_string(), Value::Text(person.to_string()));
    body.insert("kind".to_string(), Value::Text(kind.to_string()));
    body.insert(
        "roles".to_string(),
        Value::List(roles.iter().map(|r| Value::Text(r.to_string())).collect()),
    );
    append_key_event(&store.records, &store.id, owner, "add", body, time).unwrap();
}

#[test]
fn phase3_governance_full_lifecycle() {
    let tmp = std::env::temp_dir().join(format!(
        "orchard_p3_gov_{}_{}",
        std::process::id(),
        orchard_core::ledger::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let owner = KeySigner::generate();
    let admin2 = KeySigner::generate();
    let bob = KeySigner::generate();
    let ai_key = KeySigner::generate();

    let mut store =
        Store::init(&tmp, "gov-test", "code", &owner.public_key, 1_700_000_000_000).unwrap();

    let now = orchard_core::ledger::now_ms();
    add_key(&store, &owner, &owner, "owner", "p-owner", "person", &["admin", "writer"], now);
    add_key(&store, &owner, &admin2, "admin2", "p-admin2", "person", &["admin"], now + 1);
    add_key(&store, &owner, &bob, "bob", "p-bob", "person", &["writer"], now + 2);
    add_key(&store, &owner, &ai_key, "bot", "p-bob", "actor", &[], now + 3);
    store.records.settle().unwrap();
    let reg = register_of(&store).unwrap();

    // 1. Builders, teams, HR, personas
    let b_bob = builder_add(
        &mut store,
        &reg,
        &owner,
        &bob.key_id,
        Some("Bob Builder"),
        Some("bob@example.com"),
        Some("@bob"),
        Some("engineer"),
        Some("p-owner"),
    )
    .unwrap();
    assert_eq!(b_bob.person, "p-bob");
    team_add(&store, &owner, "core").unwrap();
    let t = team_member(&store, &owner, "p-bob", "core", "in").unwrap();
    assert_eq!(t.members, vec!["p-bob"]);
    hr_fact_add(&mut store, &owner, "p-bob", "completed onboarding").unwrap();
    persona_set(
        &store,
        &owner,
        "reviewer",
        &["src".to_string()],
        &["code".to_string()],
    )
    .unwrap();
    assert_eq!(personas_list(&store).unwrap().len(), 1);
    assert_eq!(load_people_state(&store).unwrap().hr_facts.len(), 1);

    // 2. Access rights & restricted marks
    let before_check = access_check(&store, &reg, "p-bob", Some("src/main.rs")).unwrap();
    assert!(before_check.read);
    assert_eq!(before_check.rule, "fallback");

    let r1 = access_set(
        &mut store,
        &reg,
        &[&owner],
        "team",
        Some("core"),
        Some("src"),
        "write",
        "core team writes src",
    )
    .unwrap();
    assert!(r1.first);
    let (_, rights, history) = rights_state(&store).unwrap();
    assert_eq!(rights.len(), 1);
    assert_eq!(history.len(), 1);

    let ok_src = access_check(&store, &reg, "p-bob", Some("src/app.rs")).unwrap();
    assert!(ok_src.read && ok_src.write);
    let no_docs = access_check(&store, &reg, "p-bob", Some("docs/secret.md")).unwrap();
    assert!(!no_docs.read);

    let mark = restricted_add(&mut store, &owner, "folder", "src/vault", "sensitive module").unwrap();
    let denied_vault = access_check(&store, &reg, "p-bob", Some("src/vault/key.rs")).unwrap();
    assert!(!denied_vault.read && denied_vault.restricted);
    restricted_remove(&mut store, &owner, &mark.id, "no longer sensitive").unwrap();
    assert!(restricted_list(&store, false).unwrap().is_empty());

    // 3. Shares
    let s1 = share_give(&mut store, &owner, "p-bob", "docs/spec.md", None, Some("review needed")).unwrap();
    let s2 = share_pass(&mut store, &bob, &s1.id, "p-admin2", "docs/spec.md", None).unwrap();
    share_confirm(&mut store, &owner, &s2.id, "yes").unwrap();
    share_end(&mut store, &owner, &s1.id, None).unwrap();
    let (shares, _) = load_shares(&store).unwrap();
    assert_eq!(shares.len(), 2);

    // 4. Holds + Hide + Two-Admin Purge
    let cid = content::put_bytes(&mut store.files, b"classified leaked payload").unwrap();
    let hold = hold_set(&mut store, &owner, "content", &cid, Some("legal review")).unwrap();
    assert!(hide_content(&mut store, &reg, &owner, &cid, "remove leak").is_err());
    hold_end(&mut store, &owner, &hold.id, Some("cleared")).unwrap();
    assert!(hold_list(&store, false).unwrap().is_empty());

    let hidden = hide_content(&mut store, &reg, &owner, &cid, "remove leak").unwrap();
    assert_eq!(hidden.state, "hidden");
    let asked = purge_ask(&mut store, &reg, &owner, &cid, "permanent purge").unwrap();
    assert!(asked.ask_seq.is_some());
    assert!(purge_agree(&mut store, &reg, &owner, &cid).is_err());
    let purged = purge_agree(&mut store, &reg, &admin2, &cid).unwrap();
    assert_eq!(purged.state, "purged");
    assert_eq!(load_gray(&store).unwrap().get(&cid).unwrap().state, "purged");

    // 5. AI Actors, Grants & Sign
    actor_define(&mut store, &owner, "researcher", Some("code analysis")).unwrap();
    let act = actor_add(&mut store, &reg, &bob, &ai_key.key_id, "researcher", None).unwrap();
    assert_eq!(act.person, "p-bob");
    let g_no = grant_check(&store, &reg, &ai_key.key_id, "src/app.rs").unwrap();
    assert!(!g_no.allowed);

    let grant = grant_give(
        &store,
        &bob,
        &ai_key.key_id,
        30,
        Some(vec!["src".to_string()]),
        vec![],
        None,
    )
    .unwrap();
    let g_yes = grant_check(&store, &reg, &ai_key.key_id, "src/app.rs").unwrap();
    assert!(g_yes.allowed);
    let g_out = grant_check(&store, &reg, &ai_key.key_id, "docs/readme.md").unwrap();
    assert!(!g_out.allowed);
    grant_end(&store, &bob, &grant.id).unwrap();
    actor_off(&mut store, &bob, &ai_key.key_id, Some("done")).unwrap();
    assert!(load_actors_state(&store).unwrap().actors.get(&ai_key.key_id).unwrap().off);

    sign_decide(&mut store, &bob, "p_demo_offer", "yes", Some("looks good")).unwrap();
    assert_eq!(sign_list(&store).unwrap().len(), 1);

    // 6. Register + Deny
    let skill_dir = tmp.join("my-skill");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(skill_dir.join("SKILL.md"), "# My Skill\n").unwrap();
    let ent = register_add_folder(&mut store, &owner, &skill_dir, "skill", "1.0.0").unwrap();
    register_review(&mut store, &owner, &ent.id, true, Some("approved")).unwrap();
    register_pick(&store, &bob, &ent.id, "p-bob", true).unwrap();
    let blk = register_deny(&mut store, &owner, "my-skill", None, Some("temp block")).unwrap();
    assert!(load_register_state(&store).unwrap().entries.get(&ent.id).unwrap().denied);
    register_undeny(&mut store, &owner, &blk.id, Some("fixed")).unwrap();
    assert!(!load_register_state(&store).unwrap().entries.get(&ent.id).unwrap().denied);

    // Switch builder off and verify access denied
    builder_set_off(&mut store, &owner, "p-bob", true, Some("left")).unwrap();
    let after_off = access_check(&store, &reg, "p-bob", Some("src/app.rs")).unwrap();
    assert!(!after_off.read);

    let _ = std::fs::remove_dir_all(&tmp);
}
