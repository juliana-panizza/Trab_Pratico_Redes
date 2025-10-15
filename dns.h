#ifndef DNS_H
#define DNS_H
#include <stdint.h>
#include <stddef.h>

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

typedef struct 
{
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} __attribute__((packed)) DNSHeader;

typedef struct 
{
    char name[256];
    uint16_t type;
    uint16_t cls;
    uint32_t ttl;
    uint16_t rdlength;
    uint8_t  rdata[512]; 
    size_t   rdata_offset;
} DNSRecord;


typedef struct 
{
    char *qname;   
    uint16_t qtype;
    uint16_t qclass;
} DNSQuestion;


typedef struct
{
    DNSHeader header;
    uint8_t *raw;    
    size_t raw_len;
} DNSResponse;


int encode_dns_query(const char *qname, uint16_t qtype, uint8_t *out_buf, size_t out_buf_len, size_t *out_len, uint16_t id, int recursion_desired);
int decode_dns_response(const uint8_t *buf, size_t buf_len, DNSResponse *resp);

int qname_encode(const char *name, uint8_t *out, size_t out_len, size_t *used);
int qname_decode(const uint8_t *msg, size_t msg_len, size_t offset, char *out_name, size_t out_name_len, size_t *consumed);

size_t dns_read_record(const uint8_t *msg, size_t msg_len, size_t offset, DNSRecord *out);
#endif /* DNS_H */
