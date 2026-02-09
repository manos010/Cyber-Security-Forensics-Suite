all: monitor.c pha.c
	gcc -o monitor monitor1.c -lssl -lcrypto
	gcc -o pha.out pha.c

run: all
	./monitor ./pha.out

clean:
	rm monitor
	rm pha.out
	rm report.txt






all: part_C.c
	gcc -o rsa part_C.c


clean:
	rm rsa
