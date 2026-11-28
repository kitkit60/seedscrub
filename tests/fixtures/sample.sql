-- Realistic staging fixture: FK links, UNIQUE constraints and nested JSON PII.
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  first_name TEXT,
  last_name TEXT,
  metadata JSONB
);

CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  total NUMERIC(10,2),
  token TEXT UNIQUE
);

CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  ip_address TEXT,
  payload JSONB
);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  user_id INTEGER,
  email TEXT
);

INSERT INTO users (id, email, phone, first_name, last_name, metadata) VALUES
 (1, 'alice@real.com', '+1-202-555-0101', 'Alice', 'Smith', '{"phone":"+1-202-555-0101","address":{"line1":"12 Main St","city":"Dhaka"},"note":"keep me"}'),
 (2, 'bob@real.com', '+1-202-555-0102', 'Bob', 'Jones', '{"phone":"+1-202-555-0102","address":{"line1":"9 Lake Rd","city":"Sylhet"},"note":"keep me"}');

INSERT INTO orders (id, user_id, total, token) VALUES
 (10, 1, 19.99, 'tok_real_1'),
 (11, 2, 29.50, 'tok_real_2');

INSERT INTO events (id, user_id, ip_address, payload) VALUES
 (100, 1, '203.0.113.7', '{"phone":"+1-202-555-0101","token":"tok_real_1"}'),
 (101, 2, '198.51.100.4', '{"phone":"+1-202-555-0102","token":"tok_real_2"}');

COPY audit (id, user_id, email) FROM stdin;
1	1	alice@real.com
2	2	bob@real.com
\.
