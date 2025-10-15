#ifndef RESOLVER_H
#define RESOLVER_H
#include <stdint.h>
#include "cache.h"

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

int resolver_lookup(const char *name, uint16_t qtype, const char *server_ip, Cache *positive, Cache *negative);

#endif /* RESOLVER_H */
