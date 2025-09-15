import { Router, Request, Response } from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { pool } from "../db";
import { aesEncryptForStorage, rsaDecryptBase64, aesDecryptPayload } from "../cryptoUtils";

const router = Router();

router.post("/register", async (req: Request, res: Response) => {
  try {
    const { encryptedKey, iv, payload } = req.body;
    const aesKey = rsaDecryptBase64(encryptedKey);
    const clear = aesDecryptPayload(payload, iv, aesKey);
    const data = JSON.parse(clear);

    const username = String(data.username).trim();
    const password = String(data.password);

    if (username.length < 3 || password.length < 6)
      return res.status(400).json({ error: "Dados inválidos" });

    const hashed = await bcrypt.hash(password, 12);
    const enc = aesEncryptForStorage(username);

    const client = await pool.connect();
    try {
      const result = await client.query(
        `INSERT INTO users (username, username_iv, password) VALUES ($1,$2,$3) RETURNING id`,
        [enc.cipher_b64, enc.iv_b64, hashed]
      );
      const userId = result.rows[0].id;
      const token = jwt.sign({ sub: userId }, process.env.JWT_SECRET || "secret", { expiresIn: "2h" });
      res.cookie("token", token, { httpOnly: true, secure: true });
      res.json({ ok: true });
    } finally {
      client.release();
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Erro interno" });
  }
});

export default router;
