// Deliberately insecure fixture for verify/tests/run.sh. Every value here is fake.
el.innerHTML = location.hash;
localStorage.setItem("auth_token", token);
const paymentSecret = import.meta.env.VITE_PAYMENT_SECRET;
const apiKey = "FAKEFAKEFAKEFAKEFAKE1234";
const win = new BrowserWindow({ webPreferences: { nodeIntegration: true } });
