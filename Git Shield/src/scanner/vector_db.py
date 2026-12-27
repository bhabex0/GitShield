"""
Vector Database Layer - Embedded for Semantic Code Search, RAG Security
Uses SQLite with custom vector extension or pure Python implementation
"""

import os
import json
import logging
import sqlite3
import hashlib
import numpy as np
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
import threading

logger = logging.getLogger(__name__)


@dataclass
class VectorDocument:
    id: str
    content: str
    embedding: List[float] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class SearchResult:
    document: VectorDocument
    score: float
    distance: float


class EmbeddingProvider:
    """Abstract embedding provider - supports multiple backends."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.provider = self.config.get('provider', 'sentence_transformers')
        self.model_name = self.config.get('model', 'all-MiniLM-L6-v2')
        self.dimension = self.config.get('dimension', 384)
        self._model = None
        self.backend = 'uninitialized'
        self._load_model()
        if self._model is None and not any(
            hasattr(self, attr) for attr in ('_client', '_tokenizer', '_ollama')
        ):
            # Deterministic hashed bag-of-words fallback. Unlike random
            # vectors this actually ranks documents by lexical overlap, so
            # search results remain meaningful without an ML dependency.
            self.backend = 'hash-fallback'

    def _load_model(self):
        """Load embedding model."""
        try:
            if self.provider == 'sentence_transformers':
                from sentence_transformers import SentenceTransformer
                self._model = SentenceTransformer(self.model_name)
                self.dimension = self._model.get_sentence_embedding_dimension()
                self.backend = f'sentence_transformers:{self.model_name}'
                logger.info(f"Loaded SentenceTransformer model: {self.model_name} (dim={self.dimension})")
            elif self.provider == 'openai':
                import openai
                self._client = openai.OpenAI(api_key=self.config.get('api_key'))
                self.backend = f'openai:{self.model_name}'
            elif self.provider == 'huggingface':
                from transformers import AutoTokenizer, AutoModel
                import torch
                self._tokenizer = AutoTokenizer.from_pretrained(self.model_name)
                self._model = AutoModel.from_pretrained(self.model_name)
                self.backend = f'huggingface:{self.model_name}'
            elif self.provider == 'ollama':
                import ollama
                self._ollama = ollama
                self.backend = f'ollama:{self.model_name}'
            else:
                raise ValueError(f"Unknown provider: {self.provider}")
        except ImportError as e:
            logger.warning(f"Embedding provider {self.provider} not available: {e}")
            self._model = None
    
    def embed(self, texts: List[str]) -> List[List[float]]:
        """Generate embeddings for texts."""
        if not texts:
            return []
        
        if self.provider == 'sentence_transformers' and self._model:
            embeddings = self._model.encode(texts, convert_to_numpy=True)
            return embeddings.tolist()
        
        elif self.provider == 'openai' and hasattr(self, '_client'):
            response = self._client.embeddings.create(
                model=self.model_name,
                input=texts
            )
            return [d.embedding for d in response.data]
        
        elif self.provider == 'huggingface' and self._model:
            import torch
            inputs = self._tokenizer(texts, padding=True, truncation=True, return_tensors="pt", max_length=512)
            with torch.no_grad():
                outputs = self._model(**inputs)
                embeddings = outputs.last_hidden_state.mean(dim=1).numpy()
            return embeddings.tolist()
        
        elif self.provider == 'ollama' and hasattr(self, '_ollama'):
            embeddings = []
            for text in texts:
                response = self._ollama.embeddings(model=self.model_name, prompt=text)
                embeddings.append(response['embedding'])
            return embeddings
        
        # Fallback: deterministic hashed token embedding
        return [self._hash_embed(text) for text in texts]

    def _hash_embed(self, text: str) -> List[float]:
        """Deterministic bag-of-words hashing embedding (L2-normalized)."""
        import hashlib
        import re as _re
        vec = np.zeros(self.dimension, dtype=np.float32)
        tokens = _re.findall(r"[a-z0-9_]+", (text or "").lower())
        if not tokens:
            vec[0] = 1.0
            return vec.tolist()
        for token in tokens:
            digest = hashlib.blake2b(token.encode('utf-8'), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], 'little') % self.dimension
            sign = 1.0 if digest[4] & 1 else -1.0
            vec[idx] += sign
        norm = float(np.linalg.norm(vec))
        if norm > 0:
            vec /= norm
        return vec.tolist()
    
    def embed_single(self, text: str) -> List[float]:
        """Generate embedding for single text."""
        return self.embed([text])[0]


class VectorIndex:
    """
    Vector index with multiple backend options:
    - HNSW (hierarchical navigable small world) - fast approximate search
    - IVF (inverted file index) - good for large datasets
    - Flat (brute force) - exact search for small datasets
    """
    
    def __init__(self, dimension: int, index_type: str = 'hnsw', config: Dict = None):
        self.dimension = dimension
        self.index_type = index_type
        self.config = config or {}
        self.index = None
        self.id_to_idx = {}
        self.idx_to_id = {}
        self._lock = threading.RLock()
        self._init_index()
    
    def _init_index(self):
        """Initialize the vector index."""
        try:
            import faiss
            
            if self.index_type == 'hnsw':
                # HNSW - good balance of speed/accuracy
                M = self.config.get('M', 16)
                ef_construction = self.config.get('ef_construction', 200)
                self.index = faiss.IndexHNSWFlat(self.dimension, M)
                self.index.hnsw.efConstruction = ef_construction
                self.index.hnsw.efSearch = self.config.get('ef_search', 128)
                
            elif self.index_type == 'ivf':
                # IVF - better for larger datasets
                nlist = self.config.get('nlist', 100)
                quantizer = faiss.IndexFlatL2(self.dimension)
                self.index = faiss.IndexIVFFlat(quantizer, self.dimension, nlist, faiss.METRIC_L2)
                
            elif self.index_type == 'flat':
                # Flat - exact search
                self.index = faiss.IndexFlatL2(self.dimension)
            
            else:
                self.index = faiss.IndexFlatL2(self.dimension)
            
            logger.info(f"Initialized FAISS {self.index_type} index (dim={self.dimension})")
            
        except ImportError:
            logger.warning("FAISS not available, using brute force search")
            self.index = None
    
    def add(self, vectors: np.ndarray, ids: List[str]) -> bool:
        """Add vectors to index."""
        with self._lock:
            try:
                if self.index is None:
                    # Brute force fallback - store in memory
                    if not hasattr(self, '_vectors'):
                        self._vectors = {}
                    for vec, id_ in zip(vectors, ids):
                        self._vectors[id_] = vec
                    return True
                
                if self.index_type == 'ivf' and not self.index.is_trained:
                    if len(vectors) >= self.index.nlist * 10:
                        self.index.train(vectors.astype(np.float32))
                    else:
                        logger.warning("Not enough vectors to train IVF index")
                        return False
                
                start_idx = len(self.idx_to_id)
                self.index.add(vectors.astype(np.float32))
                
                for i, id_ in enumerate(ids):
                    idx = start_idx + i
                    self.id_to_idx[id_] = idx
                    self.idx_to_id[idx] = id_
                
                return True
            except Exception as e:
                logger.error(f"Failed to add vectors: {e}")
                return False
    
    def search(self, query: np.ndarray, k: int = 10) -> List[Tuple[str, float]]:
        """Search for nearest neighbors."""
        with self._lock:
            try:
                if self.index is None:
                    # Brute force search
                    if not hasattr(self, '_vectors') or not self._vectors:
                        return []
                    
                    distances = []
                    for id_, vec in self._vectors.items():
                        dist = np.linalg.norm(query - vec)
                        distances.append((id_, dist))
                    distances.sort(key=lambda x: x[1])
                    return distances[:k]
                
                if self.index_type == 'ivf' and not self.index.is_trained:
                    return []
                
                query = query.reshape(1, -1).astype(np.float32)
                distances, indices = self.index.search(query, k)
                
                results = []
                for dist, idx in zip(distances[0], indices[0]):
                    if idx != -1 and idx in self.idx_to_id:
                        results.append((self.idx_to_id[idx], float(dist)))
                
                return results
            except Exception as e:
                logger.error(f"Search failed: {e}")
                return []
    
    def remove(self, ids: List[str]) -> bool:
        """Remove vectors from index (mark as deleted for FAISS)."""
        # FAISS doesn't support direct deletion easily
        # Would need to rebuild index or use a deletion mask
        logger.warning("Vector removal not fully supported in FAISS")
        return False
    
    def save(self, path: str):
        """Save index to disk."""
        with self._lock:
            try:
                if self.index and hasattr(self.index, 'ntotal') and self.index.ntotal > 0:
                    import faiss
                    faiss.write_index(self.index, f"{path}.faiss")
                
                # Save mappings
                with open(f"{path}.mapping.json", 'w') as f:
                    json.dump({
                        'id_to_idx': self.id_to_idx,
                        'idx_to_id': {str(k): v for k, v in self.idx_to_id.items()}
                    }, f)
            except Exception as e:
                logger.error(f"Failed to save index: {e}")
    
    def load(self, path: str):
        """Load index from disk."""
        with self._lock:
            try:
                import faiss
                self.index = faiss.read_index(f"{path}.faiss")
                
                with open(f"{path}.mapping.json", 'r') as f:
                    mappings = json.load(f)
                    self.id_to_idx = mappings['id_to_idx']
                    self.idx_to_id = {int(k): v for k, v in mappings['idx_to_id'].items()}
            except Exception as e:
                logger.error(f"Failed to load index: {e}")


class VectorDatabase:
    """
    Complete vector database with SQLite metadata storage and FAISS index.
    """
    
    def __init__(self, db_path: str = "./data/vector.db", config: Dict = None):
        self.db_path = db_path
        self.config = config or {}
        self.embedding_provider = EmbeddingProvider(self.config.get('embedding', {}))
        self.dimension = self.embedding_provider.dimension
        
        index_config = self.config.get('index', {})
        self.index = VectorIndex(self.dimension, index_config.get('type', 'hnsw'), index_config)
        
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._load_index()
    
    def _init_db(self):
        """Initialize SQLite schema."""
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    embedding BLOB,
                    metadata TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                
                CREATE INDEX IF NOT EXISTS idx_documents_created ON documents(created_at);
                
                CREATE TABLE IF NOT EXISTS collections (
                    name TEXT PRIMARY KEY,
                    description TEXT,
                    config TEXT,
                    created_at TEXT NOT NULL
                );
                
                CREATE TABLE IF NOT EXISTS document_collections (
                    document_id TEXT NOT NULL,
                    collection_name TEXT NOT NULL,
                    PRIMARY KEY (document_id, collection_name),
                    FOREIGN KEY (document_id) REFERENCES documents(id),
                    FOREIGN KEY (collection_name) REFERENCES collections(name)
                );
            """)
    
    def _load_index(self):
        """Load FAISS index from disk."""
        index_path = self.db_path.replace('.db', '')
        if Path(f"{index_path}.faiss").exists():
            self.index.load(index_path)
    
    def add_document(self, doc: VectorDocument, collection: str = "default") -> bool:
        """Add document to database and index."""
        try:
            # Generate embedding if not provided
            if not doc.embedding:
                doc.embedding = self.embedding_provider.embed_single(doc.content)
            
            # Store in SQLite
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    INSERT INTO documents (id, content, embedding, metadata, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        content = excluded.content,
                        embedding = excluded.embedding,
                        metadata = excluded.metadata,
                        updated_at = excluded.updated_at
                """, (
                    doc.id, doc.content,
                    np.array(doc.embedding, dtype=np.float32).tobytes(),
                    json.dumps(doc.metadata),
                    doc.created_at, datetime.now(timezone.utc).isoformat()
                ))
                
                # Add to collection
                conn.execute("""
                    INSERT OR IGNORE INTO collections (name, description, config, created_at)
                    VALUES (?, '', '{}', ?)
                """, (collection, datetime.now(timezone.utc).isoformat()))
                
                conn.execute("""
                    INSERT OR IGNORE INTO document_collections (document_id, collection_name)
                    VALUES (?, ?)
                """, (doc.id, collection))
            
            # Add to vector index
            vector = np.array(doc.embedding, dtype=np.float32).reshape(1, -1)
            self.index.add(vector, [doc.id])
            
            return True
        except Exception as e:
            logger.error(f"Failed to add document {doc.id}: {e}")
            return False
    
    def add_documents(self, docs: List[VectorDocument], collection: str = "default") -> int:
        """Batch add documents."""
        if not docs:
            return 0
        
        # Generate embeddings for all
        texts = [doc.content for doc in docs]
        embeddings = self.embedding_provider.embed(texts)
        
        for doc, emb in zip(docs, embeddings):
            doc.embedding = emb
        
        # Batch insert to SQLite
        with sqlite3.connect(self.db_path) as conn:
            now = datetime.now(timezone.utc).isoformat()
            
            # Insert documents
            for doc in docs:
                conn.execute("""
                    INSERT INTO documents (id, content, embedding, metadata, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        content = excluded.content,
                        embedding = excluded.embedding,
                        metadata = excluded.metadata,
                        updated_at = excluded.updated_at
                """, (
                    doc.id, doc.content,
                    np.array(doc.embedding, dtype=np.float32).tobytes(),
                    json.dumps(doc.metadata),
                    doc.created_at, now
                ))
            
            # Add to collection
            conn.execute("""
                INSERT OR IGNORE INTO collections (name, description, config, created_at)
                VALUES (?, '', '{}', ?)
            """, (collection, now))
            
            for doc in docs:
                conn.execute("""
                    INSERT OR IGNORE INTO document_collections (document_id, collection_name)
                    VALUES (?, ?)
                """, (doc.id, collection))
        
        # Batch add to index
        vectors = np.array([doc.embedding for doc in docs], dtype=np.float32)
        ids = [doc.id for doc in docs]
        self.index.add(vectors, ids)
        
        return len(docs)
    
    def search(self, query: str, k: int = 10, collection: str = None, 
               filter_metadata: Dict = None) -> List[SearchResult]:
        """Semantic search."""
        query_embedding = self.embedding_provider.embed_single(query)
        query_vec = np.array(query_embedding, dtype=np.float32)
        
        # Search index
        results = self.index.search(query_vec, k * 2 if collection else k)
        if not results:
            return self._sqlite_search(query_vec, k, collection, filter_metadata)
        
        # Filter by collection and metadata
        filtered = []
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            for doc_id, distance in results:
                row = conn.execute(
                    "SELECT * FROM documents WHERE id = ?", (doc_id,)
                ).fetchone()
                
                if not row:
                    continue
                
                # Check collection
                if collection:
                    coll_row = conn.execute(
                        "SELECT 1 FROM document_collections WHERE document_id = ? AND collection_name = ?",
                        (doc_id, collection)
                    ).fetchone()
                    if not coll_row:
                        continue
                
                # Check metadata filter
                if filter_metadata:
                    metadata = json.loads(row['metadata']) if row['metadata'] else {}
                    match = all(metadata.get(k) == v for k, v in filter_metadata.items())
                    if not match:
                        continue
                
                doc = VectorDocument(
                    id=row['id'],
                    content=row['content'],
                    embedding=list(np.frombuffer(row['embedding'], dtype=np.float32)) if row['embedding'] else [],
                    metadata=json.loads(row['metadata']) if row['metadata'] else {},
                    created_at=row['created_at']
                )
                
                # Convert L2 distance to similarity score (0-1)
                score = 1.0 / (1.0 + distance)
                filtered.append(SearchResult(document=doc, score=score, distance=distance))
                
                if len(filtered) >= k:
                    break
        
        return filtered

    def _sqlite_search(self, query_vec: np.ndarray, k: int = 10,
                       collection: str = None, filter_metadata: Dict = None) -> List[SearchResult]:
        """Brute-force search over embeddings persisted in SQLite.

        Used when an in-process ANN index is empty (e.g. FAISS not installed or
        process restarted after documents were stored on disk).
        """
        candidates = []
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            if collection:
                rows = conn.execute(
                    """SELECT d.* FROM documents d
                       JOIN document_collections dc ON dc.document_id = d.id
                       WHERE dc.collection_name = ?""",
                    (collection,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM documents").fetchall()
            for row in rows:
                if not row['embedding']:
                    continue
                metadata = json.loads(row['metadata']) if row['metadata'] else {}
                if filter_metadata and not all(metadata.get(key) == val for key, val in filter_metadata.items()):
                    continue
                emb = np.frombuffer(row['embedding'], dtype=np.float32)
                if emb.shape[0] != query_vec.shape[0]:
                    continue
                distance = float(np.linalg.norm(query_vec - emb))
                candidates.append((distance, row, metadata))
        candidates.sort(key=lambda item: item[0])
        results: List[SearchResult] = []
        for distance, row, metadata in candidates[:k]:
            doc = VectorDocument(
                id=row['id'],
                content=row['content'],
                embedding=list(np.frombuffer(row['embedding'], dtype=np.float32)),
                metadata=metadata,
                created_at=row['created_at'],
            )
            results.append(SearchResult(
                document=doc,
                score=1.0 / (1.0 + distance),
                distance=distance,
            ))
        return results
    
    def search_by_vector(self, vector: List[float], k: int = 10, 
                         collection: str = None) -> List[SearchResult]:
        """Search by pre-computed vector."""
        query_vec = np.array(vector, dtype=np.float32)
        results = self.index.search(query_vec, k * 2 if collection else k)
        if not results:
            return self._sqlite_search(query_vec, k, collection)
        
        filtered = []
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            
            for doc_id, distance in results:
                row = conn.execute(
                    "SELECT * FROM documents WHERE id = ?", (doc_id,)
                ).fetchone()
                
                if not row:
                    continue
                
                if collection:
                    coll_row = conn.execute(
                        "SELECT 1 FROM document_collections WHERE document_id = ? AND collection_name = ?",
                        (doc_id, collection)
                    ).fetchone()
                    if not coll_row:
                        continue
                
                doc = VectorDocument(
                    id=row['id'],
                    content=row['content'],
                    embedding=list(np.frombuffer(row['embedding'], dtype=np.float32)) if row['embedding'] else [],
                    metadata=json.loads(row['metadata']) if row['metadata'] else {},
                    created_at=row['created_at']
                )
                
                score = 1.0 / (1.0 + distance)
                filtered.append(SearchResult(document=doc, score=score, distance=distance))
                
                if len(filtered) >= k:
                    break
        
        return filtered
    
    def get_document(self, doc_id: str) -> Optional[VectorDocument]:
        """Get document by ID."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
            
            if row:
                return VectorDocument(
                    id=row['id'],
                    content=row['content'],
                    embedding=list(np.frombuffer(row['embedding'], dtype=np.float32)) if row['embedding'] else [],
                    metadata=json.loads(row['metadata']) if row['metadata'] else {},
                    created_at=row['created_at']
                )
        return None
    
    def delete_document(self, doc_id: str) -> bool:
        """Delete document (soft delete from index)."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
                conn.execute("DELETE FROM document_collections WHERE document_id = ?", (doc_id,))
            return True
        except Exception as e:
            logger.error(f"Failed to delete document: {e}")
            return False
    
    def create_collection(self, name: str, description: str = "") -> bool:
        """Create a collection."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                    INSERT INTO collections (name, description, config, created_at)
                    VALUES (?, ?, '{}', ?)
                """, (name, description, datetime.now(timezone.utc).isoformat()))
            return True
        except Exception:
            return False
    
    def list_collections(self) -> List[Dict]:
        """List all collections."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute("SELECT * FROM collections").fetchall()]
    
    def get_collection_stats(self, name: str) -> Dict:
        """Get collection statistics."""
        with sqlite3.connect(self.db_path) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM document_collections WHERE collection_name = ?", (name,)
            ).fetchone()[0]
            return {'name': name, 'document_count': count}
    
    def save_index(self):
        """Persist FAISS index to disk."""
        index_path = self.db_path.replace('.db', '')
        self.index.save(index_path)
    
    def close(self):
        """Close and save."""
        self.save_index()


def create_vector_db(db_path: str = "./data/vector.db", config: Dict = None) -> VectorDatabase:
    return VectorDatabase(db_path, config)