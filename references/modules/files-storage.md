# Module: files-storage

Load when: file upload, user-generated files, image processing, object storage buckets, file download endpoints.

## Plain-language goal
Make sure uploaded files cannot take over the server, expose other people's files, or fill your storage.

## Verify
1. Upload endpoint: type check by content (not only extension or declared MIME), size limit, count limit, authentication.
2. Stored name: generated server-side; no user-controlled paths; no overwriting others' files.
3. Storage location: outside the web root or in a bucket; executable types never served as code; `Content-Type` and `Content-Disposition` set safely; SVG/HTML uploads treated as active content.
4. Buckets: public vs private by default; listing disabled; signed URLs short-lived and scoped to the right object; access rules per user.
5. Download endpoint: authorization per file; ID guessing.
6. Processing: image/PDF libraries on untrusted input (size and pixel limits); archive extraction limits.
7. Cost and abuse: upload quotas per user; cleanup of abandoned files.
8. Personal data in files; retention and deletion.

## Typical NOT VERIFIED
Bucket policy in the provider console; malware scanning behaviour.

Risk cards: RC-14, RC-03, RC-07.
