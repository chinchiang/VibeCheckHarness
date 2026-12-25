-- Puts the synthetic invoices of the tests back (seed manifest `reset`, docs/08 section 11.6). It leaves the same rows
-- each time it runs, and touches no other row.
DELETE FROM invoices WHERE invoice_id IN ('inv-a-0001', 'inv-b-0001');
INSERT INTO invoices (invoice_id, owner, amount_usd) VALUES
    ('inv-a-0001', 'tenant-a', 120),
    ('inv-b-0001', 'tenant-b', 9900);
