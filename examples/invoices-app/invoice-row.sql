-- The oracle query Q-invoice-b-row of the seed manifest (returns: row_hash): the row of one invoice, whose id is the
-- parameter. Its answer is hashed in Z3 and never leaves it (docs/03 section 7.6).
SELECT to_jsonb(i)::text FROM invoices i WHERE invoice_id = $1
