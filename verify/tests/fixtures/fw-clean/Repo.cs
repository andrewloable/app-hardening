// Safe look-alikes: verify.sh must not flag any line in this file.
var rows = db.Users.FromSql($"SELECT * FROM Users WHERE Name = {name}");
