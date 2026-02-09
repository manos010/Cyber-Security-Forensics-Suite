#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <netinet/ether.h>
#include <string.h>
#include <openssl/md5.h>
#include <openssl/sha.h>




/*pcap_next_ex() is passed two pointer arguments, one of which points to a struct pcap_pkthdr * 
and the other points to a const u_char *. It sets the first pointer to point to a struct pcap_pkthdr 
structure with the time stamp and length values for the packet, and sets the second pointer to point 
to the first caplen bytes of the packet*/

/*struct pcap_pkthdr *header;
const u_char *packet;
 */

 #define MAX_IPS 100

 typedef struct {
    char ip[INET_ADDRSTRLEN];
    int outgoing_packets;
    int total_bytes;
    int tcp;
    int udp;
    int source_ports[50];
    int dest_ports[50];
    int src_port_count;
    int dst_port_count;
} ip_stats;

ip_stats hosts[MAX_IPS];

 int host_count = 0;


/*hash_computation func*/
void hash_comp(const char *filename) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        perror("File open failed");
        return;
    }

    MD5_CTX md5_ctx;
    SHA256_CTX sha256_ctx;
    MD5_Init(&md5_ctx);
    SHA256_Init(&sha256_ctx);

    unsigned char data[1024];
    size_t bytes;
    while ((bytes = fread(data, 1, sizeof(data), file)) > 0) {
        MD5_Update(&md5_ctx, data, bytes);
        SHA256_Update(&sha256_ctx, data, bytes);
    }

    unsigned char md5_digest[MD5_DIGEST_LENGTH];
    unsigned char sha256_digest[SHA256_DIGEST_LENGTH];
    MD5_Final(md5_digest, &md5_ctx);
    SHA256_Final(sha256_digest, &sha256_ctx);

    printf("[INFO] MD5 hash: \n");
    for (int i = 0; i < MD5_DIGEST_LENGTH; i++) printf("%02x", md5_digest[i]);
    printf("\n");

    printf("[INFO] SHA256 hash: \n");
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) printf("%02x", sha256_digest[i]);
    printf("\n");

    fclose(file);
}


/*check for duplicate ports*/

int port_exists(int *ports, int count, int port) {
    for (int i = 0; i < count; i++) {
        if (ports[i] == port) return 1;
    }
    return 0;
}
/*storing stats func*/
void update_stats(const char *ip, int size, int src_port, int dest_port, int is_tcp, int is_udp) {
    for (int i = 0; i < host_count; i++) {
        if (strcmp(hosts[i].ip, ip) == 0) {
            hosts[i].outgoing_packets++;
            hosts[i].total_bytes += size;

            if (is_tcp) {
                hosts[i].tcp++;
            }
            if (is_udp) {
                hosts[i].udp++;
            }

            if (!port_exists(hosts[i].source_ports, hosts[i].src_port_count, src_port) && hosts[i].src_port_count < 50)
                hosts[i].source_ports[hosts[i].src_port_count++] = src_port;

            if (!port_exists(hosts[i].dest_ports, hosts[i].dst_port_count, dest_port) && hosts[i].dst_port_count < 50)
                hosts[i].dest_ports[hosts[i].dst_port_count++] = dest_port;

            return;
        }
    }

    if (host_count < MAX_IPS) {
        strcpy(hosts[host_count].ip, ip);
        hosts[host_count].outgoing_packets = 1;
        hosts[host_count].total_bytes = size;
        hosts[host_count].tcp = is_tcp ;
        hosts[host_count].udp = is_udp;

        hosts[host_count].source_ports[0] = src_port;
        hosts[host_count].src_port_count = 1;

        hosts[host_count].dest_ports[0] = dest_port;
        hosts[host_count].dst_port_count = 1;

        host_count++;
    }
}



/*call ball routine for pcap_loop*/
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    

    struct ether_header *eth = (struct ether_header *)packet;
    if(ntohs(eth->ether_type) != ETHERTYPE_IP){
        return;
    }


    struct ip *ip_hdr = (struct ip *)(packet + sizeof(struct ether_header));
    char src_ip[INET_ADDRSTRLEN];
    char dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_hdr->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_hdr->ip_dst), dest_ip, INET_ADDRSTRLEN);

    int src_port = 0, dest_port = 0;
    int is_tcp = 0, is_udp = 0;


    //printf("ip :%s\n", dest_ip);
    //printf("From %s to %s\n", src_ip, dest_ip);

    if (ip_hdr->ip_p == IPPROTO_TCP) {
        struct tcphdr *tcp_hdr = (struct tcphdr *)(packet + sizeof(struct ether_header) + ip_hdr->ip_hl * 4);
        src_port = ntohs(tcp_hdr->source);
        dest_port = ntohs(tcp_hdr->dest);
        is_tcp = 1;
        //printf("Protocol: TCP | Src Port: %d | Dst Port: %d\n\n", ntohs(tcp_hdr->source), ntohs(tcp_hdr->dest));
    } else if (ip_hdr->ip_p == IPPROTO_UDP) {
        struct udphdr *udp_hdr = (struct udphdr *)(packet + sizeof(struct ether_header) + ip_hdr->ip_hl * 4);
        src_port = ntohs(udp_hdr->source);
        dest_port = ntohs(udp_hdr->dest);
        is_udp = 1;

        //printf("Protocol: UDP | Src Port: %d | Dst Port: %d\n\n", ntohs(udp_hdr->source), ntohs(udp_hdr->dest));
    }

    const char *target_ip = (char *)args;
    if(strcmp(src_ip, target_ip) != 0){
        return;
    }
    else{
        update_stats(dest_ip, header->len, src_port, dest_port, is_tcp, is_udp);

    }

}


int main(int argc, char *argv[]){
    if(argc!=3){
        fprintf(stderr, "Usage: %s traffic.pcap {ip}\n", argv[0]);
        return 1;
    }

    /*info from arguments*/
    char *wanted_file = argv[1];
    char *wanted_ip = argv[2];

    

    pcap_t *handle;
    char errbuff[PCAP_ERRBUF_SIZE];

    handle = pcap_open_offline(argv[1], errbuff);
    if(handle == NULL){
        fprintf(stderr, "Could not open pcap files: %s \n", errbuff);
        return -1;
    }

    /*print info for hashes*/

    printf("[INFO] Application started with argument '%s'\n", wanted_file);
    hash_comp(wanted_file);
    printf("[INFO] Initialized data structures\n");
    
   
    printf("Filtering traffic of %s\n", wanted_ip);
    if(pcap_loop(handle, 0, packet_handler, (u_char *)wanted_ip)<0){
        fprintf(stderr, "pcap loop error: %s \n", errbuff);
        pcap_close(handle);
        return -1;
    }

    pcap_close(handle);


    
    
    //printf("HOST COUNT %d\n", host_count);
    for (int i = 0; i < host_count; i++) {
        printf("IP: %s\n", hosts[i].ip);
        printf("%d outgoing packets [%d bytes]\n", hosts[i].outgoing_packets, hosts[i].total_bytes);
    
        printf("Source Ports: ");
        for (int j = 0; j < hosts[i].src_port_count; j++) {
            printf("%d ", hosts[i].source_ports[j]);
        }
        printf("\n");
    
        printf("Dest Ports: ");
        for (int j = 0; j < hosts[i].dst_port_count; j++) {
            printf("%d ", hosts[i].dest_ports[j]);
        }
        printf("\n");
    
        printf("Protocols: ");
        if (hosts[i].tcp > 0) printf("TCP ");
        if (hosts[i].udp > 0) printf("UDP");
        printf("\n\n");
    }
    
    return 0;


    
}