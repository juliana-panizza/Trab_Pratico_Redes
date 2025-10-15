#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

int send_udp_query(const char *server_ip, uint16_t port, const uint8_t *query, size_t query_len, uint8_t *response, size_t response_max, size_t *response_len, int timeout_s)
{
    if (!server_ip || !query || query_len == 0 || !response || !response_len)
    {
        return -1;
    }

    // Estrutura socket genérica para armazenar os tipos que posso ter: IPV4 e IPV6
    int sockfd;
    struct sockaddr_storage servaddr;
    socklen_t servlen = 0;
    memset(&servaddr, 0, sizeof(servaddr));

    if (strchr(server_ip, ':')) 
    {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)&servaddr;
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, server_ip, &addr6->sin6_addr) <= 0) 
        {
            perror("inet_pton IPv6");
            return -1;
        }
        sockfd = socket(AF_INET6, SOCK_DGRAM, 0);
        servlen = sizeof(*addr6);
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)&servaddr;
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons(port);
        if (inet_pton(AF_INET, server_ip, &addr4->sin_addr) <= 0) 
        {
            perror("inet_pton IPv4");
            return -1;
        }
        sockfd = socket(AF_INET, SOCK_DGRAM, 0);
        servlen = sizeof(*addr4);
    }

    if (sockfd < 0) 
    {
        perror("socket");
        return -1;
    }

    ssize_t sent = sendto(sockfd, query, query_len, 0, (struct sockaddr *)&servaddr, servlen);
    if (sent < 0) 
    {
        perror("sendto");
        close(sockfd);
        return -1;
    }

    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sockfd, &fds);

    struct timeval tv;
    tv.tv_sec = timeout_s;
    tv.tv_usec = 0;

    int ret = select(sockfd + 1, &fds, NULL, NULL, &tv);
    if (ret == 0) 
    {
        close(sockfd);
        return -2;
    } else if (ret < 0) {
        perror("select");
        close(sockfd);
        return -1;
    }

    struct sockaddr_storage src_addr;
    socklen_t addr_len = sizeof(src_addr);
    ssize_t recvd = recvfrom(sockfd, response, response_max, 0, (struct sockaddr *)&src_addr, &addr_len);
    if (recvd < 0)
     {
        perror("recvfrom");
        close(sockfd);
        return -1;
    }

    *response_len = (size_t)recvd;
    close(sockfd);
    return 0;
}


int send_tcp_query(const char *server_ip, uint16_t port, const uint8_t *query, size_t query_len, uint8_t *response, size_t response_max, size_t *response_len, int timeout_s)
{
    if (!server_ip || !query || query_len == 0 || !response || !response_len)
    {
        return -1;
    }

    int sockfd;
    struct sockaddr_storage servaddr;
    socklen_t servlen = 0;
    memset(&servaddr, 0, sizeof(servaddr));

    if (strchr(server_ip, ':')) 
    {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)&servaddr;
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, server_ip, &addr6->sin6_addr) <= 0) 
        {
            perror("inet_pton IPv6");
            return -1;
        }
        sockfd = socket(AF_INET6, SOCK_STREAM, 0);
        servlen = sizeof(*addr6);
    } else {
        struct sockaddr_in *addr4 = (struct sockaddr_in *)&servaddr;
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons(port);
        if (inet_pton(AF_INET, server_ip, &addr4->sin_addr) <= 0) 
        {
            perror("inet_pton IPv4");
            return -1;
        }
        sockfd = socket(AF_INET, SOCK_STREAM, 0);
        servlen = sizeof(*addr4);
    }

    if (sockfd < 0) 
    {
        perror("socket");
        return -1;
    }

    struct timeval tv;
    tv.tv_sec = timeout_s;
    tv.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (connect(sockfd, (struct sockaddr *)&servaddr, servlen) < 0) 
    {
        perror("connect");
        close(sockfd);
        return -1;
    }

    uint16_t len = htons((uint16_t)query_len);
    if (write(sockfd, &len, 2) != 2) 
    {
        perror("write length");
        close(sockfd);
        return -1;
    }

    if (write(sockfd, query, query_len) != (ssize_t)query_len) 
    {
        perror("write query");
        close(sockfd);
        return -1;
    }

    uint16_t resp_len_net;
    if (read(sockfd, &resp_len_net, 2) != 2) 
    {
        perror("read length");
        close(sockfd);
        return -1;
    }

    uint16_t resp_len = ntohs(resp_len_net);
    if (resp_len > response_max)
    {
        resp_len = response_max;

    }
        

    ssize_t recvd = read(sockfd, response, resp_len);
    if (recvd < 0) 
    {
        perror("read response");
        close(sockfd);
        return -1;
    }

    *response_len = (size_t)recvd;
    close(sockfd);
    return 0;
}
