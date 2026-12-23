// Optional public interoperability fixture. Node.js with OpenSSL 3.5 ML-KEM.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const seed = Buffer.from(Array.from({length:64}, (_,i)=>i));
// PKCS #8, id-alg-ml-kem-512, seed-only form.
const der = Buffer.concat([Buffer.from("3054020100300b060960864801650304040104428040","hex"),seed]);
const sk = crypto.createPrivateKey({format:"der",type:"pkcs8",key:der});
const pk = crypto.createPublicKey(sk);
const raw = pk.export({format:"der",type:"spki"}).subarray(-800);
const {ciphertext,sharedKey} = crypto.encapsulate(pk);
if (sk.asymmetricKeyType!=="ml-kem-512" || ciphertext.length!==768 ||
    !sharedKey.equals(crypto.decapsulate(sk,ciphertext))) throw Error("ML-KEM-512 fixture failed");
fs.writeFileSync(path.join(__dirname,"mlkem512.bin"),Buffer.concat([raw,ciphertext,sharedKey]));
