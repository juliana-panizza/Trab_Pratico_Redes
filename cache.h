#ifndef CACHE_H
#define CACHE_H
#include <stdint.h>
#include <time.h>
#include <stddef.h>

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

typedef struct CacheEntry 
{
    char *name;                 /* Nome do domínio (alocado) */
    uint16_t qtype;             /* Tipo da consulta (A, AAAA, MX etc.) */
    uint8_t *data;              /* Bytes da resposta (pacote bruto) */
    size_t data_len;            /* Tamanho dos dados */
    time_t expires;             /* Tempo de expiração */
    int is_negative;
    struct CacheEntry *next;    /* Próxima entrada (lista encadeada) */
} CacheEntry;

typedef struct 
{
    CacheEntry *head;           /* Início da lista */
    size_t max_entries;         /* Capacidade máxima */
    size_t count;               /* Número atual de entradas */
} Cache;

int cache_init(Cache *c, size_t max_entries);
void cache_free(Cache *c);
int cache_lookup(Cache *c, const char *name, uint16_t qtype, uint8_t **out_data, size_t *out_len);
int cache_insert(Cache *c, const char *name, uint16_t qtype, const uint8_t *data, size_t len, uint32_t ttl);

#endif /* CACHE_H */


