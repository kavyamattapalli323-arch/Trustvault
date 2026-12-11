ALTER TABLE documents
  ADD COLUMN deleted_at TIMESTAMPTZ NULL;

CREATE INDEX idx_documents_active_owner
  ON documents (owner_id)
  WHERE deleted_at IS NULL;

CREATE TABLE document_shares (
  id BIGSERIAL PRIMARY KEY,
  document_id BIGINT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
  shared_with_user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  permission TEXT NOT NULL CHECK (permission IN ('view', 'download')),
  created_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX idx_document_shares_active_unique
  ON document_shares (document_id, shared_with_user_id)
  WHERE revoked_at IS NULL;

CREATE INDEX idx_document_shares_recipient_active
  ON document_shares (shared_with_user_id)
  WHERE revoked_at IS NULL;
