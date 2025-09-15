import { Router, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { pool } from "../db";
import { aesEncryptForStorage, aesDecryptFromStorage, rsaDecryptBase64, aesDecryptPayload } from "../cryptoUtils";

const router = Router();

function getUserIdFromToken(req: Request): number | null {
  try {
    const token = req.cookies?.token || req.headers["authorization"]?.split(" ")[1];
    if (!token) return null;
    const decoded = jwt.verify(token, process.env.JWT_SECRET || "secret") as any;
    return decoded.sub;
  } catch {
    return null;
  }
}

router.post("/add-contact", async (req: Request, res: Response) => {
  const userId = getUserIdFromToken(req);
  if (!userId) return res.status(401).json({ error: "Não autenticado" });

  try {
    const { encryptedKey, iv, payload } = req.body;
    const aesKey = rsaDecryptBase64(encryptedKey);
    const clear = aesDecryptPayload(payload, iv, aesKey);
    const data = JSON.parse(clear);

    const encName = aesEncryptForStorage(data.name);
    const encPhone = aesEncryptForStorage(data.phone);

    const client = await pool.connect();
    try {
      await client.query(
        `INSERT INTO contacts (user_id, name, name_iv, phone, phone_iv) VALUES ($1,$2,$3,$4,$5)`,
        [userId, encName.cipher_b64, encName.iv_b64, encPhone.cipher_b64, encPhone.iv_b64]
      );
      res.json({ ok: true });
    } finally {
      client.release();
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Erro interno" });
  }
});

router.get("/contacts", async (req: Request, res: Response) => {
  const userId = getUserIdFromToken(req);
  if (!userId) return res.status(401).json({ error: "Não autenticado" });

  try {
    const client = await pool.connect();
    const result = await client.query(
      `SELECT id, name, name_iv, phone, phone_iv FROM contacts WHERE user_id = $1`,
      [userId]
    );
    client.release();

    const contacts = result.rows.map((r) => ({
      id: r.id,
      name: aesDecryptFromStorage(r.name, r.name_iv),
      phone: aesDecryptFromStorage(r.phone, r.phone_iv),
    }));

    res.json({ contacts });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Erro interno" });
  }
});

export default router;
