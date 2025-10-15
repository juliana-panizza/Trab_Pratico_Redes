#include "dns.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <arpa/inet.h> 

// Feito por: Juliana Suchy Panizza RGA: 2023.1904.043-6

static inline uint16_t read_u16_be(const uint8_t *p) 
{
    return (uint16_t)p[0] << 8 | (uint16_t)p[1];
}

static inline void write_u16_be(uint8_t *p, uint16_t v) 
{
    p[0] = (v >> 8) & 0xFF; //Pega a parte mais significativa. Deslocamento a esquerda.
    p[1] = v & 0xFF; //Pega a parte menos significativa. Deslocamento a direita.
}


int qname_encode(const char *name, uint8_t *out, size_t out_len, size_t *used) 
{
    if (!name || !out || !used) 
    {
        return -1; //Se algum parâmetro for vazio, não é pra continuar
    }

    size_t n = strlen(name);
    if (n == 0) 
    { 
        if (out_len < 1) 
        {
            return -1;
        }

        out[0] = 0;
        *used = 1;
        return 0;
    }

    size_t pos = 0;
    const char *label = name;
    const char *p = name;

    while (1) 
    {
        if (*p == '.' || *p == '\0') 
        {
            size_t lablen = p - label;
            if (lablen == 0 || lablen > 63) 
            {
                return -1; 
            }

            if (pos + 1 + lablen >= out_len)
            {
                return -1;
            } 

            out[pos++] = (uint8_t)lablen;
            memcpy(out + pos, label, lablen);
            pos += lablen;
            if (*p == '\0')
            {
                break;
            }
            p++;
            label = p;
        } else {
            p++;
        }
    }

    if (pos >= out_len) 
    {
        return -1;
    }
    out[pos++] = 0;
    *used = pos;
    return 0;
}

int qname_decode(const uint8_t *msg, size_t msg_len, size_t offset, char *out_name, size_t out_name_len, size_t *consumed) 
{
    if (!msg || !out_name || !consumed) 
    {
        return -1;    
    }
    size_t pos = offset;
    size_t outpos = 0;
    int jumped = 0;
    size_t jump_offset = 0; /* para contar consumidos quando há jumps */
    size_t max_steps = 256; /* para evitar loops infinitos */

    while (max_steps--) 
    {
        if (pos >= msg_len) 
        {
            return -1;
        }
        uint8_t len = msg[pos];

        if ((len & 0xC0) == 0xC0) 
        {
            if (pos + 1 >= msg_len) 
            {
                return -1;
            }
            uint16_t pointer = ((len & 0x3F) << 8) | msg[pos + 1];
            if (!jumped) 
            {
                jump_offset = pos + 2 - offset; 
            }
            pos = pointer;
            jumped = 1;
            continue;
        }

        if (len == 0) 
        {
            if (!jumped) 
            {
                jump_offset = pos + 1 - offset;
            }
            break;
        }

        pos++;
        if (pos + len > msg_len)
        { 
            return -1;
        }

        if (outpos + len + 1 >= out_name_len)
        { 
            return -1;
        }

        memcpy(out_name + outpos, msg + pos, len);
        outpos += len;
        pos += len;

        if (msg[pos] != 0) 
        {
            out_name[outpos++] = '.';
        } else {
            /* POSSO APAGAR ISSO */
        }
    }

    if (outpos >= out_name_len)
    { 
        return -1;
    }

    out_name[outpos] = '\0';
    *consumed = jump_offset;
    return 0;
}

int encode_dns_query(const char *qname, uint16_t qtype, uint8_t *out_buf, size_t out_buf_len, size_t *out_len, uint16_t id, int recursion_desired) 
{
    if (!qname || !out_buf || !out_len) 
    {
        return -1;
    }

    if (out_buf_len < 12) 
    {
        return -1;
    }

    memset(out_buf, 0, out_buf_len);

    write_u16_be(out_buf + 0, id); 
    uint16_t flags = 0;
    if (recursion_desired) 
    {
        flags |= 1 << 8;
    } 

    write_u16_be(out_buf + 2, flags);
    write_u16_be(out_buf + 4, 1); /* QDCOUNT = 1 */
    write_u16_be(out_buf + 6, 0); /* ANCOUNT */
    write_u16_be(out_buf + 8, 0); /* NSCOUNT */
    write_u16_be(out_buf + 10, 0); /* ARCOUNT */

    size_t pos = 12;

    size_t qused = 0;
    if (qname_encode(qname, out_buf + pos, out_buf_len - pos, &qused) != 0) 
    {
        return -1;
    }

    pos += qused;

    /* QTYPE */
    if (pos + 4 > out_buf_len) 
    {
        return -1;
    }

    write_u16_be(out_buf + pos, qtype);
    pos += 2;
    /* QCLASS */
    write_u16_be(out_buf + pos, 1);
    pos += 2;

    if (pos + 11 > out_buf_len)
    { 
        return -1;
    }


    out_buf[pos++] = 0;


    write_u16_be(out_buf + pos, 41);
    pos += 2;


    write_u16_be(out_buf + pos, 4096);
    pos += 2;

    out_buf[pos++] = 0;
    out_buf[pos++] = 0;

    write_u16_be(out_buf + pos, 0);
    pos += 2;
    write_u16_be(out_buf + pos, 0);
    pos += 2;

    write_u16_be(out_buf + 10, 1);

    *out_len = pos;
    return 0;
}

int decode_dns_response(const uint8_t *buf, size_t buf_len, DNSResponse *resp) {
    if (!buf || !resp) 
    {
        return -1;
    }
    
    if (buf_len < 12) 
    {
        return -1;
    }
    
    resp->raw = (uint8_t *)buf; 
    resp->raw_len = buf_len;
    resp->header.id = read_u16_be(buf + 0);
    resp->header.flags = read_u16_be(buf + 2);
    resp->header.qdcount = read_u16_be(buf + 4);
    resp->header.ancount = read_u16_be(buf + 6);
    resp->header.nscount = read_u16_be(buf + 8);
    resp->header.arcount = read_u16_be(buf + 10);
    return 0;
}


size_t dns_read_record(const uint8_t *msg, size_t msg_len, size_t offset, DNSRecord *out) {
    if(offset >= msg_len || !out) 
    {
        return 0;
    }
    
    size_t consumed = 0;
    if (qname_decode(msg, msg_len, offset, out->name, sizeof(out->name), &consumed) != 0) 
    {
        return 0;
    }

    offset += consumed;

    if (offset + 10 > msg_len) 
    {
        return 0;
    }
    
    out->type = (msg[offset] << 8) | msg[offset + 1];
    out->cls  = (msg[offset + 2] << 8) | msg[offset + 3];
    out->ttl  = (msg[offset + 4] << 24) | (msg[offset + 5] << 16) | (msg[offset + 6] << 8) | msg[offset + 7];
    out->rdlength = (msg[offset + 8] << 8) | msg[offset + 9];
    offset += 10;

    if (offset + out->rdlength > msg_len) 
    {
        return 0;
    }

    if (out->rdlength > sizeof(out->rdata)) 
    {
        return 0; 
    }
      
    out->rdata_offset = offset;
    memcpy(out->rdata, msg + offset, out->rdlength);
    offset += out->rdlength;

    return offset;
}

