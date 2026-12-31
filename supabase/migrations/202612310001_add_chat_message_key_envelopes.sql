-- MY DESIRE Chat: additive E2EE message envelope support.
-- Safe to re-run. Does not delete or rewrite existing messages.
-- Run in the existing Supabase project before sending encrypted messages.
ALTER TABLE public.confidential_messages
  ADD COLUMN IF NOT EXISTS key_envelopes jsonb NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN public.confidential_messages.key_envelopes IS
  'Per-device encrypted content-key envelopes; contains no plaintext message content.';
