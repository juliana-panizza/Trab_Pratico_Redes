#ifndef NET_H
#define NET_H
#include <stdint.h>
#include <stddef.h>

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

int send_udp_query(const char *server_ip, uint16_t port, const uint8_t *query, size_t query_len, uint8_t *response, size_t response_max, size_t *response_len, int timeout_s);
                   
int send_tcp_query(const char *server_ip, uint16_t port, const uint8_t *query, size_t query_len, uint8_t *response, size_t response_max, size_t *response_len, int timeout_s);

#endif /* NET_H */
