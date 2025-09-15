import crypto from "crypto";
import fs from "fs";
import dotenv from "dotenv";

dotenv.config();

const privatePem = fs.readFileSync("./keys/private.pem", "utf8");
export const publicPem = fs.readFileSync("./keys/public.pem", "utf8");
const masterKey = Buffer.from(process.env.MASTER_KEY_BASE64 || "", "base64");

// AES para dados em repouso
export function aesEncryptForStorage(plain: string) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", masterKey, iv);
  const enc = Buffer.concat([cipher.update(Buffer.from(plain, "utf8")), cipher.final()]);
  return { cipher_b64: enc.toString("base64"), iv_b64: iv.toString("base64") };
}

export function aesDecryptFromStorage(cipher_b64: string, iv_b64: string) {
  const iv = Buffer.from(iv_b64, "base64");
  const enc = Buffer.from(cipher_b64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-cbc", masterKey, iv);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return dec.toString("utf8");
}

// RSA-OAEP para recuperar chave AES enviada pelo cliente
export function rsaDecryptBase64(encryptedKeyB64: string): Buffer {
  const encrypted = Buffer.from(encryptedKeyB64, "base64");
  return crypto.privateDecrypt(
    { key: privatePem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    encrypted
  );
}

// AES-CBC para descriptografar payload vindo do cliente
export function aesDecryptPayload(payload_b64: string, iv_b64: string, aesKey: Buffer) {
  const iv = Buffer.from(iv_b64, "base64");
  const enc = Buffer.from(payload_b64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-cbc", aesKey, iv);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return dec.toString("utf8");
}
