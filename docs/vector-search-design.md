# Проектирование Vector Search (DATA-5)
- Текущий Compose использует обычный `redis:7.4-alpine` без RediSearch; рабочий vector search не реализован.
- Проектная схема: `@@ft.create@@` (RediSearch >= 2.10), `bge-small-en-v1.5` (`v1`, `DIM=384`, `FLOAT32`, `COSINE`), Blue-Green переиндексация через `@@ft.aliasupdate@@`.
- Реализованный `validate_embedding_for_indexing` отвергает `mock`, пустые векторы, неверную размерность, `NAN`/`INF`, нулевую норму и переполнение конечного `FLOAT32`.
