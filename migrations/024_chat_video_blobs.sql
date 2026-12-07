-- A video clip a chat message carries is stored as its own kind of blob,
-- `chat_video`, beside `chat_image` / `chat_audio` / `chat_document`. The
-- closed `blob_type` set widens by that one value; the set is the canonical
-- `BlobType` enum's (streamscope-core `audit::blob_type`) plus
-- `video_generation_output`, forward-declared for async video (Sora/Veo)
-- content capture and kept.
--
-- The previous release never writes `chat_video` and still fits the wider set.
-- It does not know the kind, though: after a rollback, an audit list or detail
-- holding a request that recorded a clip under this release fails to load
-- until the install rolls forward again (stated in the CHANGELOG; nothing is
-- lost — the rows and blobs are kept).
-- Clips it stored as `chat_document` stay as they are: a blob is keyed by its
-- type, and its audit rows name it so.

-- A metadata-only change, but it needs the table's exclusive lock: give up
-- rather than queue behind a long transaction. A failed migration rolls back
-- whole and the previous release still fits the database.
SET LOCAL lock_timeout = '15s';

-- One statement: no moment without a CHECK. NOT VALID skips the scan of the
-- existing rows, every one of which the narrower CHECK held to a subset of
-- this set; every new or updated row is checked.
-- migration-lint: allow cross_migration, widening the blob_type CHECK of audit_media_blobs (001) — the previous release writes only values the new set holds
ALTER TABLE audit_media_blobs
    DROP CONSTRAINT audit_media_blobs_blob_type_check,
    ADD CONSTRAINT audit_media_blobs_blob_type_check
        CHECK (blob_type IN (
            'request_upload', 'response_body', 'chat_image', 'chat_audio',
            'chat_document', 'chat_file', 'chat_video', 'image_generation_output',
            'video_generation_output'
        )) NOT VALID;
