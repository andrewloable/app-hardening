// Safe look-alikes: verify.sh must not flag any line in this file.
export const Badge = ({ user }) => <span>{!!user && user.name}</span>;
const rows = await sql`SELECT * FROM users WHERE name = ${name}`;
