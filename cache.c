#include "cache.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

static char *my_strdup(const char *s) 
{
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *r = malloc(n);
    if (r) memcpy(r, s, n);
    return r;
}

static void free_entry(CacheEntry *e) 
{
    if (!e) return;
    free(e->name);
    free(e->data);
    free(e);
}

int cache_init(Cache *c, size_t max_entries)
{
    if (!c) return -1;
    c->head = NULL;
    c->max_entries = max_entries;
    c->count = 0;
    return 0;
}

void cache_free(Cache *c) 
{
    if (!c)
    {
        return;
    }
    CacheEntry *cur = c->head;
    while (cur) {
        CacheEntry *n = cur->next;
        free_entry(cur);
        cur = n;
    }
    c->head = NULL;
    c->count = 0;
}

int cache_lookup(Cache *c, const char *name, uint16_t qtype, uint8_t **out_data, size_t *out_len)
{
    if (!c || !name || !out_data || !out_len) 
    {
        return 0;
    }

    time_t now = time(NULL);
    *out_data = NULL;
    *out_len = 0;

    CacheEntry *prev = NULL;
    CacheEntry *cur = c->head;

    while (cur) {
        /* Remove entradas expiradas */
        if (cur->expires <= now) 
        {
            CacheEntry *tofree = cur;
            if (prev)
            {
                prev->next = cur->next;
            } else {    
                c->head = cur->next;
            }
            cur = cur->next;
            free_entry(tofree);
            c->count--;
            continue;
        }

        /* Checa se o nome e o tipo batem */
        if (cur->qtype == qtype && strcmp(cur->name, name) == 0) 
        {
            // Hit Negativo
            if (cur->is_negative) 
            {
                printf("[CACHE] HIT negativo para %s (sem registros válidos)\n", name);
                return -1;  // indica resposta negativa
            }

            // Hit positivo
            *out_len = cur->data_len;
            *out_data = NULL;

            if (cur->data && *out_len > 0)
            {
                *out_data = malloc(*out_len);
                if (*out_data) 
                {
                    memcpy(*out_data, cur->data, *out_len);
                }
            }

            return 1;
        }

        // Segue pra próxima entrada
        prev = cur;
        cur = cur->next;
    }

    return 0;
}

int cache_insert(Cache *c, const char *name, uint16_t qtype, const uint8_t *data, size_t len, uint32_t ttl) 
{
    if (!c || !name || (len > 0 && !data)) 
    {
        return -1;
    }
    
    CacheEntry *e = malloc(sizeof(CacheEntry));
    if (!e)
    { 
        return -1;
    }

    e->name = my_strdup(name);
    e->qtype = qtype;
    e->data_len = len;
    e->data = NULL;
    
    if (len > 0 || data == NULL) 
    {
        e->is_negative = 1;
    } else {
        e->is_negative = 0;
        e->data = malloc(len);
        if (!e->data) {
            free_entry(e);
            return -1;
        }
        memcpy(e->data, data, len);
    }

    e->expires = time(NULL) + ttl;
    e->next = c->head;
    c->head = e;
    c->count++;

    /* Exedeu o limite?*/
    if (c->count > c->max_entries) 
    {
        CacheEntry *cur = c->head;
        CacheEntry *prev = NULL;
        while (cur && cur->next) 
        {
            prev = cur;
            cur = cur->next;
        }
        if (cur) 
        {
            if (prev) prev->next = NULL;
            else c->head = NULL;
            free_entry(cur);
            c->count--;
        }
    }
    
    return 0;
}
