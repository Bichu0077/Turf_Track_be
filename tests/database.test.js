import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createDatabase, readMigrations } from './helpers/fakeSupabase.js';

test('the migration upgrades the existing database, locks it down and can be re-run', async (t) => {
  const db = await createDatabase({ migrate: false });
  t.after(() => db.close());
  const [baseline, upgrade] = readMigrations();
  await db.exec(baseline);

  // The live project before the upgrade: open policies, and profiles without emails
  const { rows: [{ id }] } = await db.query("insert into auth.users (email) values ('Asha@Example.com') returning id");
  await db.query("insert into profiles (id, name) values ($1, 'Asha')", [id]);
  await db.exec('create policy "anyone can update" on profiles for update to authenticated using (true)');
  await db.exec('create policy "anyone can read" on profiles for select using (true)');
  const as = async (role, sql) => {
    try { return await db.transaction(async (tx) => { await tx.exec(`set local role ${role}`); return tx.query(sql); }); } catch (e) { return e; }
  };
  const promote = "update profiles set role = 'admin' returning role";
  assert.equal((await as('authenticated', promote)).rows[0].role, 'admin', 'the hole exists before the upgrade');

  await db.exec(upgrade);
  await db.exec(upgrade);

  for (const role of ['anon', 'authenticated']) {
    for (const table of ['profiles', 'turfs', 'bookings', 'pending_verifications', 'user_activities']) {
      assert.match((await as(role, `select * from ${table}`)).message, /permission denied/, `${role} ${table}`);
    }
    assert.match((await as(role, promote)).message, /permission denied/);
    assert.match((await as(role, "select claim_verification_attempt(gen_random_uuid(), 'x', 1)")).message, /permission denied/);
  }
  assert.equal((await as('service_role', 'select email from profiles')).rows[0].email, 'asha@example.com');
});
