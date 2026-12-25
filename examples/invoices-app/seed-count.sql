-- The verify query of the seed manifest; its parameters are the ids of the two seeds
SELECT count(*) FROM invoices WHERE invoice_id IN ($1, $2)
