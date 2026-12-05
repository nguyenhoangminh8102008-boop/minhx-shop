const { Pool } = require('pg');
let bcrypt;
try { bcrypt = require('bcryptjs'); } catch (e) { try { bcrypt = require('bcrypt'); } catch (e2) {} }

async function runSync() {
  const connectionString = process.env.DATABASE_URL || 
    `postgres://${process.env.DB_USER || process.env.POSTGRES_USER || 'postgres'}:${process.env.DB_PASSWORD || process.env.POSTGRES_PASSWORD || 'postgres'}@${process.env.DB_HOST || 'db'}:${process.env.DB_PORT || 5432}/${process.env.DB_NAME || process.env.POSTGRES_DB || 'apex_store'}`;

  const pool = new Pool({ connectionString, ssl: connectionString.includes('neon.tech') ? { rejectUnauthorized: false } : false });
  const adminUser = process.env.ADMIN_USERNAME || 'admin_moi';
  const adminEmail = process.env.ADMIN_EMAIL || 'admin@tenmiencuaban.com';
  const adminPass = process.env.ADMIN_PASSWORD || 'MatKhauMoiCuaBan@2026';
  const adminDisplay = process.env.ADMIN_DISPLAY_NAME || 'Administrator';

  for (let i = 0; i < 15; i++) {
    try { await pool.query('SELECT 1'); break; } catch (e) { await new Promise(r => setTimeout(r, 2000)); }
  }

  try {
    const res = await pool.query(`
      SELECT column_name, is_nullable, column_default, data_type 
      FROM information_schema.columns 
      WHERE table_schema = 'public' AND table_name = 'users'
    `);
    const colsInfo = res.rows;
    if (colsInfo.length === 0) return;

    const hashed = bcrypt ? await bcrypt.hash(adminPass, 10) : adminPass;
    const insertCols = [];
    const insertVals = [];

    for (const c of colsInfo) {
      const name = c.column_name;
      if (name === 'id' || c.column_default !== null) continue;

      if (name === 'username' || name === 'name') {
        insertCols.push(name); insertVals.push(adminUser);
      } else if (name === 'display_name' || name === 'full_name') {
        insertCols.push(name); insertVals.push(adminDisplay);
      } else if (name === 'email') {
        insertCols.push(name); insertVals.push(adminEmail);
      } else if (['password', 'password_hash', 'pass'].includes(name)) {
        insertCols.push(name); insertVals.push(hashed);
      } else if (name === 'role') {
        insertCols.push(name); insertVals.push('admin');
      } else if (name === 'is_admin' || name === 'is_active') {
        insertCols.push(name); insertVals.push(true);
      } else if (c.is_nullable === 'NO') {
        insertCols.push(name);
        insertVals.push(c.data_type.includes('int') || c.data_type.includes('numeric') ? 0 : (c.data_type === 'boolean' ? true : 'admin'));
      }
    }

    const conflictCol = insertCols.includes('email') ? 'email' : (insertCols.includes('username') ? 'username' : null);
    const placeholders = insertVals.map((_, idx) => `$${idx + 1}`).join(', ');

    if (conflictCol) {
      const updates = insertCols.filter(c => c !== conflictCol).map(c => `${c} = EXCLUDED.${c}`).join(', ');
      await pool.query(
        `INSERT INTO users (${insertCols.join(', ')}) VALUES (${placeholders}) ON CONFLICT (${conflictCol}) DO UPDATE SET ${updates}`,
        insertVals
      );
    } else {
      await pool.query(`DELETE FROM users WHERE ${insertCols[0]} = $1`, [insertVals[0]]);
      await pool.query(`INSERT INTO users (${insertCols.join(', ')}) VALUES (${placeholders})`, insertVals);
    }
    console.log(`[SYNC OK] Da dong bo Admin (${adminUser} / ${adminEmail}) thanh cong!`);
  } catch (err) {
    console.error('[SYNC ERROR]', err.message);
  } finally {
    await pool.end();
  }
}
runSync();


