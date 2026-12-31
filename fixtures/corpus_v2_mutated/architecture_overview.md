# Architecture Overview

The retrieval platform separates document ingestion, vector indexing, and agent tool execution into isolated services.

Every ingested document receives a deterministic `source_id` and SHA-256 content digest stored alongside its chunk metadata in ChromaDB.

Query-time retrieval passes results through a pre-execution taint scanner before any chunk enters the agent context window.
