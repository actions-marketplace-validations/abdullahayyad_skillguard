CREATE TABLE products (id serial PRIMARY KEY, name text, category text, price_cents int, description text, image_base64 text);
CREATE TABLE orders (id serial PRIMARY KEY, user_id int, created_at timestamptz DEFAULT now(), shipping_address jsonb);
CREATE TABLE order_items (id serial PRIMARY KEY, order_id int REFERENCES orders, product_id int REFERENCES products, quantity int, unit_price_cents int);
CREATE TABLE countries (code char(2) PRIMARY KEY, name text);
