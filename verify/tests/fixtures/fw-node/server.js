// Deliberately insecure fixture for verify/tests/run.sh. Nothing here is real.
const agent = new https.Agent({ rejectUnauthorized: false });
const rows = await db.query(`SELECT * FROM users WHERE name = '${name}'`);
