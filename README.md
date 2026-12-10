# File upload attack surface: follow the bytes, not the form

Every file upload feature is a question the application answers wrong on purpose: "do you trust the person who named this file?" Almost every implementation I have tested in twelve years of red teaming answers yes at least once -- at the extension check, at the storage path, at the serving layer, or at the processing pipeline. The upload is rarely the vulnerability; it is the delivery mechanism, and the actual flaw lives wherever the uploaded bytes are next interpreted. That reframing changes both testing and defense: the assessment has to follow the file -- name, bytes, storage, serving, processing -- and the defender has to instrument the same journey, because each handoff is where trust gets granted by accident.

## The name is the first trust boundary, and it is usually in the wrong place

The classic failure pattern is validation at submission and interpretation at retrieval. A .NET application checking forbidden extensions with a deny-list, or a PHP stack that once accepted `shell.php.jpg` because the parser checked the last extension while Apache's handler configuration executed on the first -- these are the same design error: the security decision is made against a string the attacker controls, at the layer least able to enforce it. Examples I have actually used in engagements: double extensions against an IIS short-name plus ASP.NET deny-list setup, null-byte truncation against the PHP 5.3.x era (`shell.php%00.jpg` registering as `shell.php`), and case-variant extensions (`.pHp`) against case-sensitive deny-lists. The modern version of the same failure is object storage: an S3 bucket or Azure blob container that serves user uploads with a content type derived from the file's own metadata rather than the storage's access path. The file is not executed by the storage, but it is served back to browsers, and the browser executes what the storage serves. The fix is architectural, not per-feature: user-supplied filenames never reach the filesystem or the serving layer as-is -- generate storage names, keep the original as display metadata only, and let the serving layer dictate content type and disposition:

```
# attacker's requeest shape against a metadata-trusting storage layer
curl -X PUT "https://bucket.s3.amazonaws.com/uploads/avatar.svg" \
  -H "Content-Type: image/svg+xml" \
  --data-binary @payload.svg
# storage serves Content-Type from the PUT header -> inline SVG executes
```

The second-order meaning: the filename, the content type, and the disposition are three separate trust decisions, and most implementations let the attacker cast at least one of the three votes. The serving check that follows the upload is three lines and decides most of the engagement:

```
curl -sI https://app.tld/uploads/a7f3c2 -H "Origin: https://app.tld" \
  | grep -iE "content-type|content-disposition|content-security"
# inline + attacker-influenced type = stored XSS in the app origin
```

## Where the bytes are interpreted is where the bug is

Modern upload pipelines process files, and processing is the real attack surface. Image libraries with memory corruption (the ImageTragick class of 2016, CVE-2016-3714 and friends, where delegate commands interpolated user-controlled filenames into shell execution), PDF processors with parser bugs, Office pipelines where a DOCX is a ZIP of XML and the XML parser is XXE-prone -- I have used all three classes. The XXE-in-DOCX case deserves its own emphasis because it defeats the "documents are safe" assumption entirely: a Word file is a zip archive, the XML inside can carry a DTD, and if the processing stack's XML parser resolves external entities, the upload endpoint becomes a file-read and SSRF primitive against the internal network. I have converted a benign-looking resume upload into AWS metadata access through exactly that path. The testing discipline that follows: upload polyglots and format-legal malicious files, not just renamed shells -- a valid PNG carrying an SVG payload, a valid DOCX carrying an XXE, a valid PDF with embedded JavaScript all get past magic-byte checks and reach the processing layer where the money is. The second-order point: every processor in the pipeline is an untrusted-code-execution surface running with the application's privileges, and most organizations run image processing in the same container as their application logic. Segmentation of processing -- a stripped-down worker, no credentials in its environment, no network path to anything sensitive -- converts a potential RCE into a sandbox escape problem, which is a much harder attack.

## Serving is where XSS actually happens

The most reliable upload outcome is not server-side execution, it is browser-side execution at the serving URL. An SVG uploaded as an image and served inline is arbitrary JavaScript in the application's origin -- no CSP bypass needed if the serving path does not set a restrictive Content-Security-Policy, and `Content-Disposition: inline` is the default behavior of most storage layers and static file servers. HTML files served from the application's origin are the same finding with more impact, because the session cookie rides along. The test is simple and I run it on every engagement: upload a file whose content is JavaScript, fetch the serving URL, and inspect the headers. If the content type is attacker-influenced or the disposition is inline and the origin is the application, that is stored XSS deliverable to other users. The defense that actually works is origin separation -- serve uploads from a separate domain so application cookies and origin trust do not extend to user content -- plus `Content-Disposition: attachment` and a content type fixed by the server. The reason this matters more than sanitization is economics: sanitization has to be right against every browser behavior forever; origin separation is a DNS record.

## Archives: the quiet path with the loudest outcomes

Archive uploads (ZIP import features, bulk migration tools, backup restore) are the class teams underestimate most. ZIP slip -- an archive entry whose path contains traversal sequences, so the extractor writes outside the destination -- is a named and still-reproducing bug class, and the underlying pattern resurfaced in the runc Leaky Vessels work, CVE-2024-21626. The reason it persists is that extraction code is written once against the happy path and the attacker controls the archive contents completely. The same trust failure shows up in symlink handling (an entry that is a symlink to `/etc/cron.d`, followed by a second entry that writes through it) and in decompression bombs, which turn a user-facing feature into a denial-of-service primitive. My test set for any archive feature: traversal paths, absolute paths, symlinks, nested archives, and a resource-exhaustion sample.

| Stage | Attack | Artifact it leaves | Defender control |
|---|---|---|---|
| name validation | double ext / null byte / case | anomalous filename in access log | server-generated names |
| storage metadata | attacker-set Content-Type | PUT headers in CDN/storage logs | fixed type per prefix |
| processing | XXE in DOCX, ImageTragick | parser errors, outbound SSRF callbacks | egress deny + hardened parser |
| serving | inline SVG/HTML XSS | GET of uploaded file with 200 | Content-Disposition attachment |
| extraction | zip slip / symlinks | files outside destination dir | canonicalized entry paths |

## Defender telemetry: what remains observable when an upload succeeds

A successful upload exploit leaves a chain of artifacts because the file has to travel. What I build detections on: webserver access logs for POST/PUT to upload endpoints followed shortly by GETs of the same objects from the tester's own file -- fetch-after-upload is the universal exploitation signature regardless of the payload class; a PHP-less uploads zone enforced at the webserver config (no `php_admin_flag engine off` shortcuts -- a location block that denies script handlers outright), with filesystem monitoring for any executable-created file under the uploads tree; egress logs from the processing worker -- XXE and metadata SSRF both generate outbound connections that legitimate image processing never does, and a worker with no egress policy is a finding before it is an incident; and object-storage access logs checked for `Content-Type` values the platform never assigns. The honey element: a canary object prefix (`/uploads/.audit/`) with alerting on any write -- probing for directory writability is the first step of every upload exploitation chain I have run, and it is cheap to make loud.

One field note, phrased honestly: the upload finding I have repeated most often across engagements is not a clever bypass at all -- it is an application that validates the extension correctly and then serves the stored file from the same origin with the client-declared content type. Everything needed for stored XSS was granted by one response header, in an app whose upload validation was genuinely good. The lesson repeats: the vulnerability is never at the form; it is at the next place the bytes are trusted.

Never ask "is this upload safe" -- ask "where will these bytes be interpreted, by whom, with whose privileges, and with what origin," because every answer you cannot give is an attacker's design document.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
