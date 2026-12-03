CREATE TABLE public.shared_notes (
    id bigint PRIMARY KEY,
    owner_id uuid NOT NULL
);
