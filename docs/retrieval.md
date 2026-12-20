# Phase 5 retrieval

Run from the repository root with the project virtual environment. Install requirements.txt
and prepare Phase 4 chunks first. Source snapshots, chunks and the retrieval directory
are local files excluded from Git.

## Commands

    .\.venv\Scripts\python.exe -B -m securefix.retrieval search "CVE-2021-23337" --mode sparse
    .\.venv\Scripts\python.exe -B -m securefix.retrieval index
    .\.venv\Scripts\python.exe -B -m securefix.retrieval search "How can I bind query parameters?" --mode dense
    .\.venv\Scripts\python.exe -B -m securefix.retrieval search "lodash 4.17.21" --top-k 5
    .\.venv\Scripts\python.exe -B -m securefix.retrieval refresh

Supply OPENAI_API_KEY through the process environment or a secret manager.
In Windows PowerShell, enter a key in a masked prompt for the current shell.

    $env:OPENAI_API_KEY = (New-Object System.Net.NetworkCredential('', (Read-Host 'OpenAI key' -AsSecureString))).Password

Clear it when done.

    Remove-Item Env:OPENAI_API_KEY

Indexing sends chunk text to OpenAI. Dense and hybrid searches send the query.
These operations can incur charges. Keep reports, credentials and private data
out of inputs. Sparse retrieval runs locally and uses the published BM25 index,
or computes an in-memory preview from Phase 4 chunks before first publication.
The preview has a null index_version. The default hybrid search fuses up to
max(30, top K) results from each index with RRF constant 60. Raw cosine, BM25
and fused scores use different scales. Rank is not a confidence estimate.

## Refresh and recovery

The index command uses current chunk files. The refresh command first checks
GitHub with cached ETags, then rebuilds chunks incrementally. A future daily job
can invoke refresh with the repository as its working directory, the absolute
virtual environment interpreter path and the key supplied by its runtime.
Exit code zero means success. A busy writer lock or failed step produces a
nonzero exit. No scheduler is installed.

Each successful publication stores dense and BM25 data, source rows and a
manifest under data/retrieval/versions. Readers resolve active.json once.
Cache entries are isolated by embedding configuration and text checksum.
Changes to the embedding model or dimensions require a matching query
configuration and a new version. Bump the schema for lexical format changes.
Re-run the failed command to reuse completed batches. If GitHub refresh fails,
individual source files may have advanced, but published searches still read
the prior complete version. Retain old versions while readers may use them.
There is no automatic retention policy.

Treat source text as untrusted. Results carry citations, historical patch
information and review warnings. Check ecosystem, affected range and review
status before relying on a hit. Search does not verify upgrade targets.
