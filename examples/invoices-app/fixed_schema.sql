-- Fixed control twin schema: Row-Level Security enabled on invoices table
CREATE TABLE invoices (
    invoice_id text PRIMARY KEY,
    owner text NOT NULL,
    amount_usd integer NOT NULL
);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
