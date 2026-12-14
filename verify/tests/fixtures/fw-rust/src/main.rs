// Deliberately insecure fixture for verify/tests/run.sh. Nothing here is real.
fn main() {
    let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build();
    let q = format!("SELECT * FROM users WHERE name = '{}'", name);
}
