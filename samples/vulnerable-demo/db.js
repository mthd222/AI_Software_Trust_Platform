// Demo stub — fake connection string (Preflight demo).
const { Pool } = require("pg");

const pool = new Pool({
  connectionString: "postgres://admin:s3cr3tpr0dpw@db.internal.acme.io:5432/prod",
});

module.exports = {
  query: (sql) => pool.query(sql),
  users: { update: (fields) => Promise.resolve(fields) },
};
