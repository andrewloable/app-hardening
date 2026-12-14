package main

// Safe look-alikes: verify.sh must not flag any line in this file.
func find(db *sql.DB, id string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = $1", id)
}
