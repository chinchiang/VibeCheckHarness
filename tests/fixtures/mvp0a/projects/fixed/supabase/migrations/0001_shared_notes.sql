CREATE TABLE public.shared_notes (
    id bigint PRIMARY KEY,
    owner_id uuid NOT NULL
);

ALTER TABLE public.shared_notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY owner_reads_notes ON public.shared_notes
    FOR SELECT TO authenticated USING (owner_id = auth.uid());
