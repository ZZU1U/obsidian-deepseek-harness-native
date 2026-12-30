// Offline regression for local browser-session credentials and v1 cookie claims.
// Usage: node scripts/auth-compat-regress.mjs
// No real credentials are read or printed: fixtures and keys are synthetic.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = path.dirname(fileURLToPath(import.meta.url));
const require2 = createRequire(import.meta.url);
const src = fs.readFileSync(path.join(here, "..", "main.js"), "utf8");
const authBlock = /\/\* ==== AUTH-PURE-BEGIN[\s\S]*?AUTH-PURE-END ==== \*\//.exec(src);
if (!authBlock) {
    console.error("FAIL AUTH-PURE block not found");
    process.exit(1);
}
const ns = new Function("crypto", "require", `
    ${authBlock[0]}
    return { authReadSecret, authMintCookie, authMintFromCredentials, AUTH_COOKIE_LIFETIME_MS };
`)(crypto, require2);

let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
    console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? " -> " + detail : ""}`);
    ok ? pass++ : fail++;
};
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const verifyV1 = (value, secret) => {
    const parts = String(value || "").split(".");
    if (parts.length !== 3 || parts[0] !== "v1") return null;
    const expected = crypto.createHmac("sha256", secret).update(parts[1]).digest("base64url");
    if (parts[2] !== expected) return null;
    try { return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")); } catch (_e) { return null; }
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dsh-auth-compat-"));
try {
    const target = Buffer.alloc(32, 0x42);
    const decoy = Buffer.alloc(32, 0x17);
    const other = Buffer.alloc(32, 0x2a);
    const fixture = [
        "version: 1",
        "records:",
        "  client-remote-connection/browser-session:",
        "    kind: test-fixture",
        "    payload:",
        "      version: 1",
        `      secret: ${b64u(decoy)}`,
        "  unrelated-account:",
        "    payload:",
        `      secret: ${b64u(other)}`,
        "  client-connection/browser-session:",
        "    kind: test-fixture",
        "    payload:",
        "      version: 1",
        `      secret: ${b64u(target)}`,
        "  tail-record:",
        "    payload:",
        `      secret: ${b64u(other)}`,
        "",
    ].join("\n");
    const cred = path.join(tmp, ".credentials.yaml");
    fs.writeFileSync(cred, fixture, { mode: 0o600 });

    const chosen = ns.authReadSecret(cred);
    check("reads local client-connection/browser-session secret, not remote decoy",
        Buffer.isBuffer(chosen) && chosen.equals(target) && !chosen.equals(decoy));
    check("missing credentials file returns undefined", ns.authReadSecret(path.join(tmp, "missing.yaml")) === undefined);

    const before = Date.now();
    const minted = ns.authMintCookie("127.0.0.1:3080", target);
    const after = Date.now();
    const claims = verifyV1(minted.value, target);
    check("cookie name is derived from authority", minted.name === "dsh-auth-" + b64u(crypto.createHash("sha256").update("127.0.0.1:3080").digest()));
    check("v1 payload carries a valid HMAC for the local secret", !!claims && verifyV1(minted.value, decoy) === null);
    check("payload version is 1", claims?.version === 1);
    check("deviceKind is unknown", claims?.deviceKind === "unknown");
    const nonce = typeof claims?.nonce === "string" ? Buffer.from(claims.nonce, "base64url") : Buffer.alloc(0);
    check("nonce is 16 random bytes", nonce.byteLength === 16, `bytes=${nonce.byteLength}`);
    check("authority and lifetime match the requested session",
        claims?.authority === "127.0.0.1:3080"
        && Number.isFinite(claims?.issuedAt) && claims.issuedAt >= before - 1001 && claims.issuedAt <= after
        && Number.isFinite(claims?.expiresAt) && claims.expiresAt - claims.issuedAt === ns.AUTH_COOKIE_LIFETIME_MS);

    const again = ns.authMintCookie("127.0.0.1:3080", target);
    const claimsAgain = verifyV1(again.value, target);
    check("fresh nonce yields a new signed payload while the cookie name stays stable",
        again.name === minted.name && again.value !== minted.value && claimsAgain?.nonce !== claims?.nonce);

    const header = ns.authMintFromCredentials("http://127.0.0.1:3080/", cred);
    const eq = typeof header === "string" ? header.indexOf("=") : -1;
    const headerName = eq > 0 ? header.slice(0, eq) : "";
    const headerClaims = eq > 0 ? verifyV1(header.slice(eq + 1), target) : null;
    check("minted cookie header uses the local secret and valid v1 claims",
        headerName === minted.name && headerClaims?.version === 1 && headerClaims?.deviceKind === "unknown"
        && headerClaims?.authority === "127.0.0.1:3080" && verifyV1(header.slice(eq + 1), decoy) === null);
} finally {
    fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
