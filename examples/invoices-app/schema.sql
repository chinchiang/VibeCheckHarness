-- Vulnerable twin schema: missing Row-Level Security on invoices table
CREATE TABLE invoices (
    invoice_id text PRIMARY KEY,
    owner text NOT NULL,
    amount_usd integer NOT NULL
);
