import { hashPassword } from "@/app/lib/auth";
import pool from "@/app/lib/db";
import type { NextApiRequest, NextApiResponse } from "next";


export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  const { email, password, name } = req.body;

  if (!email || !password) return res.status(400).json({ error: "Missing email or password" });

  try {
    const client = await pool.connect();
    const userExists = await client.query("SELECT id FROM users WHERE email = $1", [email]);
    if (userExists.rows.length > 0) {
      client.release();
      return res.status(409).json({ error: "User already exists" });
    }

    const hashed = await hashPassword(password);
    const result = await client.query(
      "INSERT INTO users (email, password, name) VALUES ($1, $2, $3) RETURNING id, email, name",
      [email, hashed, name]
    );
    client.release();

    return res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Server error" });
  }
}
