import { Router } from "express";
import { pool } from "../db.js";

export const reports = Router();

// Dashboard: list of a user's orders with product names
reports.get("/users/:id/orders", async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM orders o JOIN order_items i ON i.order_id = o.id
     JOIN products p ON p.id = i.product_id WHERE o.user_id = $1`,
    [req.params.id]
  );
  res.json(rows.map((r) => ({ orderId: r.order_id, product: r.name, placedAt: r.created_at })));
});

// Monthly revenue per category
reports.get("/revenue", async (_req, res) => {
  const { rows } = await pool.query("SELECT * FROM order_items i JOIN products p ON p.id = i.product_id");
  const byCategory = {};
  for (const r of rows) {
    byCategory[r.category] = (byCategory[r.category] || 0) + r.quantity * r.unit_price_cents;
  }
  res.json(byCategory);
});

// Country list for the signup form (never changes)
reports.get("/countries", async (_req, res) => {
  const { rows } = await pool.query("SELECT * FROM countries");
  res.json(rows.map((r) => r.name));
});

// Admin: every product
reports.get("/products", async (_req, res) => {
  const { rows } = await pool.query("SELECT * FROM products ORDER BY id");
  res.json(rows.map((r) => ({ id: r.id, name: r.name, price: r.price_cents })));
});
