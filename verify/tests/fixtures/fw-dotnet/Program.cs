// Deliberately insecure fixture for verify/tests/run.sh. Nothing here is real.
var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator };
var rows = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'");
app.UseDeveloperExceptionPage();
app.MapPost("/pay", Pay).DisableAntiforgery();
