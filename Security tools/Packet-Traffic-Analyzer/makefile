all: analyze_pcap.c
	gcc -o analyze_pcap analyze_pcap.c -lpcap -lcrypto

	
run: all
	./analyze_pcap traffic.pcap 192.168.153.1

clean:
	rm -f analyze_pcap