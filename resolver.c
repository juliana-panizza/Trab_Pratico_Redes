#include "resolver.h"
#include "dns.h"
#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define DEFAULT_TTL 300
#define MAX_CNAME_CHAIN 5 

static const char *ROOT_SERVERS[] = 
{
    "198.41.0.4",
    "199.9.14.201",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    NULL
};

int resolver_lookup(const char *name, uint16_t qtype, const char *server_ip, Cache *positive, Cache *negative)
{
    if (!name || !server_ip || !positive || !negative)
    {
        return -1;
    }
    printf("\n[resolver] Consultando %s (qtype=%u) via %s\n", name, qtype, server_ip);

    uint8_t *cached = NULL;
    size_t cached_len = 0;
    int cache_res = cache_lookup(positive, name, qtype, &cached, &cached_len);
    if (cache_res == 1) 
    {
        printf("[resolver] Cache HIT positiva para %s (%zu bytes)\n", name, cached_len);
        free(cached);
        return 0;
    }

    cache_res = cache_lookup(negative, name, qtype, &cached, &cached_len);
    if (cache_res == 1 || cache_res == -1) 
    {
        printf("[resolver] Cache HIT negativa (NXDOMAIN/NODATA) para %s\n", name);
        free(cached);
        return -2;
    }

    uint8_t query[512];
    size_t query_len = 0;
    uint16_t id = rand() & 0xFFFF;

    if (encode_dns_query(name, qtype, query, sizeof(query), &query_len, id, 1) != 0) 
    {
        fprintf(stderr, "[resolver] Erro ao montar consulta.\n");
        return -1;
    }

    uint8_t response[2048];
    size_t response_len = 0;
    int ret = send_udp_query(server_ip, 53, query, query_len, response, sizeof(response), &response_len, 3);
    if (ret != 0) 
    {
        fprintf(stderr, "[resolver] Erro/timeout na consulta UDP.\n");
        return -1;
    }

    DNSResponse resp;
    if (decode_dns_response(response, response_len, &resp) != 0) 
    {
        fprintf(stderr, "[resolver] Falha ao interpretar resposta.\n");
        return -1;
    }

    uint8_t rcode = resp.header.flags & 0x000F;
    if (rcode == 3) 
    {
        printf("[resolver] Dominio nao existe (NXDOMAIN).\n");
        cache_insert(negative, name, qtype, NULL, 0, DEFAULT_TTL);
        return -2;
    }

    if (rcode == 0 && resp.header.ancount == 0 && resp.header.nscount == 0) 
    {
        printf("[resolver] Dominio existe, mas sem registros do tipo pedido (NODATA).\n");
        cache_insert(negative, name, qtype, NULL, 0, DEFAULT_TTL);
        return -2;
    }

    if (resp.header.ancount == 0 && resp.header.nscount > 0) 
    {
        printf("[resolver] Nenhum registro direto encontrado. Seguindo delegacoes (NS + glue)...\n");

        size_t offset = 12; 
        size_t consumed = 0;
        char tmpname[256];

        if (qname_decode(response, response_len, offset, tmpname, sizeof(tmpname), &consumed) == 0)
        {
            offset += consumed + 4; // QTYPE + QCLASS
        }
            char ns_name[256] = {0};
    for (int i = 0; i < resp.header.nscount; i++) 
    {
        DNSRecord rec;
        size_t new_offset = dns_read_record(response, response_len, offset, &rec);
        if (new_offset == 0) 
        {
            break;
        }

        offset = new_offset;

        if (rec.type == 2) 
        { 
            size_t dummy = 0;
            if (qname_decode(response, response_len, rec.rdata_offset, ns_name, sizeof(ns_name), &dummy) == 0) 
            {
                printf("  NS delegado: %s\n", ns_name);
                break;
            } else {
                printf("  NS delegado: (falha ao decodificar rdata)\n");
            }
        }
    }


    char ns_ip[INET6_ADDRSTRLEN] = {0}; 
    for (int i = 0; i < resp.header.arcount; i++) 
    {
        DNSRecord rec;
        size_t new_offset = dns_read_record(response, response_len, offset, &rec);
        if (new_offset == 0) 
        {
            break;
        }
        offset = new_offset;

        if (ns_name[0] == '\0') 
        {
            continue;
        }
        char recname_norm[256], nsname_norm[256];
        strncpy(recname_norm, rec.name, sizeof(recname_norm)-1); recname_norm[255] = 0;
        strncpy(nsname_norm, ns_name, sizeof(nsname_norm)-1); nsname_norm[255] = 0;
    
        if (recname_norm[strlen(recname_norm)-1] == '.') 
        {
            recname_norm[strlen(recname_norm)-1] = '\0';
        }

        if (nsname_norm[strlen(nsname_norm)-1] == '.') 
        {
            nsname_norm[strlen(nsname_norm)-1] = '\0';
        }

        for (char *p = recname_norm; *p; ++p) 
        {
            if (*p >= 'A' && *p <= 'Z') 
            {
                *p = *p - 'A' + 'a';
            }
        }

        for (char *p = nsname_norm; *p; ++p) 
        {
            if (*p >= 'A' && *p <= 'Z') 
            {
                *p = *p - 'A' + 'a';
            }
        }

        if (strcmp(recname_norm, nsname_norm) == 0) 
        {
            if (rec.type == 1 && rec.rdlength == 4)
            {
                char ip4[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, rec.rdata, ip4, sizeof(ip4));
                printf("  Glue encontrado: %s → %s\n", ns_name, ip4);
                printf("[resolver] Consultando %s via %s...\n", name, ip4);
                return resolver_lookup(name, qtype, ip4, positive, negative);
            } else if (rec.type == 28 && rec.rdlength == 16) {
                char ip6[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, rec.rdata, ip6, sizeof(ip6));
                printf("  Glue AAAA encontrado: %s → %s\n", ns_name, ip6);
                printf("[resolver] Consultando %s via %s...\n", name, ip6);
                return resolver_lookup(name, qtype, ip6, positive, negative);
            }
        }
    }

    printf("[resolver] Nenhum glue encontrado. Tentando resolver IP de %s...\n", ns_name);

    if (strlen(ns_name) > 0) 
    {
        resolver_lookup(ns_name, 1, ROOT_SERVERS[0], positive, negative);

        uint8_t *tmp = NULL;
        size_t tmp_len = 0;
        if (cache_lookup(positive, ns_name, 1, &tmp, &tmp_len) == 1 && tmp) 
        {
            DNSResponse ns_resp;
            if (decode_dns_response(tmp, tmp_len, &ns_resp) == 0) 
            {
                size_t off2 = 12;
                size_t consumed2 = 0;
                /* pular QD */
                if (qname_decode(tmp, tmp_len, off2, tmpname, sizeof(tmpname), &consumed2) == 0)
                {
                    off2 += consumed2 + 4;
                }

                for (int i = 0; i < ns_resp.header.ancount; i++) {
                    DNSRecord rec2;
                    size_t n2 = dns_read_record(tmp, tmp_len, off2, &rec2);
                    if (n2 == 0) 
                    {
                        break;
                    }

                    /* se for A */
                    if (rec2.type == 1 && rec2.rdlength == 4) 
                    {
                        char ip4[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, rec2.rdata, ip4, sizeof(ip4));
                        printf("[resolver] Consultando %s diretamente em %s...\n", name, ip4);
                        free(tmp);
                        return resolver_lookup(name, qtype, ip4, positive, negative);
                    }

                    off2 = n2;
                }
            }

            free(tmp);
        }
    }

    printf("[resolver] Falha ao seguir delegacao (sem glue nem IP resolvido).\n");
    return -1;
}


    if (resp.header.flags & 0x0200) 
    {
        printf("[resolver] Resposta truncada, refazendo via TCP...\n");
        response_len = 0;
        int tcp_ret = send_tcp_query(server_ip, 53, query, query_len,
                                     response, sizeof(response), &response_len, 5);
        if (tcp_ret != 0)
        {
            return -1;
        }

        if (decode_dns_response(response, response_len, &resp) != 0)
        {
            return -1;
        }
        
    }

    size_t offset = 12;
    size_t consumed2 = 0;
    char qtmp[256];
    if (qname_decode(response, response_len, offset, qtmp, sizeof(qtmp), &consumed2) == 0)
    {
        offset += consumed2 + 4;
    }

    printf("[resolver] --- ANSWER SECTION ---\n");
    char cname_target[256] = {0};
    int found_ip = 0;

    for (int i = 0; i < resp.header.ancount; i++) 
    {
        DNSRecord rec;
        size_t new_offset = dns_read_record(response, response_len, offset, &rec);
        if (new_offset == 0) 
        {
            break;
        }

        offset = new_offset;

        printf("  Nome: %s | Tipo: %u | TTL: %u\n", rec.name, rec.type, rec.ttl);
        if (rec.type == 1 && rec.rdlength == 4) 
        {
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, rec.rdata, ip, sizeof(ip));
            printf("  → Endereco IPv4: %s\n", ip);
            cache_insert(positive, name, qtype, response, response_len, rec.ttl);
            found_ip = 1;
        } else if (rec.type == 28 && rec.rdlength == 16) {
            char ip6[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, rec.rdata, ip6, sizeof(ip6));
            printf("  → Endereco IPv6: %s\n", ip6);
            cache_insert(positive, name, qtype, response, response_len, rec.ttl);
            found_ip = 1;
        } else if (rec.type == 5) {
            size_t dummy = 0;
            qname_decode(response, response_len, rec.rdata - response, cname_target, sizeof(cname_target), &dummy);
            printf("  → CNAME: %s\n", cname_target);
        }
    }

    if (found_ip) 
    {
        return 0;
    }

    if (strlen(cname_target) > 0) 
    {
        static int depth = 0;
        if (depth >= MAX_CNAME_CHAIN) 
        {
            fprintf(stderr, "[resolver] Cadeia de CNAME muito longa\n");
            return -1;
        }
        depth++;
        printf("[resolver] Seguindo CNAME para %s...\n", cname_target);
        int result = resolver_lookup(cname_target, qtype, server_ip, positive, negative);
        depth--;
        return result;
    }

    printf("[resolver] Nenhum registro A/AAAA encontrado.\n");
    cache_insert(negative, name, qtype, NULL, 0, DEFAULT_TTL);
    return -2;
}
