#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "cache.h"
#include "dns.h"
#include "net.h"
#include "resolver.h"

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

static uint16_t qtype_from_str(const char *s) 
{

    if (!s) return 1; /* default A */
    if (strcasecmp(s, "A") == 0) return 1;
    if (strcasecmp(s, "NS") == 0) return 2;
    if (strcasecmp(s, "CNAME") == 0) return 5;
    if (strcasecmp(s, "SOA") == 0) return 6;
    if (strcasecmp(s, "MX") == 0) return 15;
    if (strcasecmp(s, "TXT") == 0) return 16;
    if (strcasecmp(s, "AAAA") == 0) return 28;
    if (strcasecmp(s, "DNSKEY") == 0) return 48;

    return 1;
}

int main(int argc, char **argv) 
{
    const char *name = NULL;
    const char *ns = NULL;
    const char *mode;
    uint16_t qtype = 1; 

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) 
        {
            name = argv[++i];
        } else if (strcmp(argv[i], "--qtype") == 0 && i + 1 < argc) {
            qtype = qtype_from_str(argv[++i]);
        } else if (strcmp(argv[i], "--ns") == 0 && i + 1 < argc) {
            ns = argv[++i];
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else {
            return 1;
        }
    }
    
    Cache positive, negative;
    if (cache_init(&positive, 50) != 0 || cache_init(&negative, 50) != 0) 
    {
        fprintf(stderr, "Erro ao inicializar caches\n");
        return 1;
    }

    uint8_t *data = NULL;
    size_t data_len = 0;
    if (cache_lookup(&positive, name, qtype, &data, &data_len)) 
    {
        printf("[CACHE POSITIVA] HIT para %s (qtype=%u), %zu bytes\n", name, qtype, data_len);
        free(data);
    } else if (cache_lookup(&negative, name, qtype, &data, &data_len)) {
        printf("[CACHE NEGATIVA] HIT (nome ou tipo negativo) para %s (qtype=%u)\n", name, qtype);
        free(data);
        #include "resolver.h"
    } 
        else 
    {
        printf("CACHE MISS para %s (qtype=%u). Iniciando resolucao...\n", name, qtype);

        const char *server = NULL;

        if (mode && strcasecmp(mode, "iterative") == 0) {
            printf("[main] Modo iterativo selecionado.\n");
            server = "198.41.0.4";  
        } 
        else {
            printf("[main] Modo recursivo selecionado.\n");
            server = ns ? ns : "8.8.8.8";
        }

        resolver_lookup(name, qtype, server, &positive, &negative);
    }
    
    cache_free(&positive);
    cache_free(&negative);
    return 0;
}
