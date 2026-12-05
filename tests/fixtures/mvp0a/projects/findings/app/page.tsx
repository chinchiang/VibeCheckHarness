"use client";
import { createClient } from "@supabase/supabase-js";

export function notesQuery() {
  const client = createClient("http://127.0.0.1:1", process.env.NEXT_PUBLIC_NOTES_SERVICE_ROLE_KEY ?? "");
  return client.from("shared_notes").select("id");
}

export default function Page() {
  return <main>Notes fixture</main>;
}
