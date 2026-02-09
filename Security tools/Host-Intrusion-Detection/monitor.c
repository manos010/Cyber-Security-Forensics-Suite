#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <errno.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <time.h>
#include <dirent.h>
#include <ctype.h>

#define MAX_SYSCALLS 600 //range for linux different sys call numbers 
#define MAX_STR_LEN 5000


//array for syscalls
char *syscall_names[MAX_SYSCALLS];
//counter for each syscall
unsigned long sys_counter[MAX_SYSCALLS];
FILE *report;

void f_print(const char *msg) {
    time_t now = time(NULL);
    char buf[80];
    strftime(buf, sizeof(buf), "%d-%b-%y %H:%M:%S", localtime(&now)); /*format:[20-Mar-25 13:53:43] */
    fprintf(report, "[INFO] [%s] %s\n", buf, msg);
    
}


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
    fprintf(report, "[INFO] MD5 hash: \n");
    for (int i = 0; i < MD5_DIGEST_LENGTH; i++){
        printf("%02x", md5_digest[i]);
        fprintf(report, "%02x", md5_digest[i]);
    }
    printf("\n");
    fprintf(report, "\n");

    printf("[INFO] SHA256 hash: \n");
    fprintf(report, "[INFO] SHA256 hash: \n");
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++){ 
        printf("%02x", sha256_digest[i]);
        fprintf(report, "%02x", sha256_digest[i]);
    }
    printf("\n");
    fprintf(report, "\n");

    /*fprintf(report, "[INFO] MD5 hash: \n");
    for (int i = 0; i < MD5_DIGEST_LENGTH; i++) {fprintf(report, "%02x", md5_digest[i]);}
    fprintf(report, "\n");

    fprintf(report, "[INFO] SHA256 hash: \n");
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {fprintf(report, "%02x", sha256_digest[i]);}
    fprintf(report, "\n");*/

    fclose(file);
}

void static_analysis(const char *filename) {
    FILE *f = fopen(filename, "rb");
    if (!f){
        return;
    }

    char buffer[MAX_STR_LEN];
    int len = 0, ch;
    f_print("Extracting strings:");

    while ((ch = fgetc(f)) != EOF) {
        if (isprint(ch)) {
            
            buffer[len] = ch;
            len = len +1;
            if (len >= MAX_STR_LEN - 1) len = 0;
            /*similar to GNU strings, prints the printable character sequences that are at least 4 characters long*/
        } else if (len >= 4) {
            buffer[len] = '\0';
            fprintf(report, "%s\n", buffer);
            len = 0;
        } else {
            len = 0;
        }
    }
    fclose(f);
}
void sys_call_tracking(pid_t child) {
    int status;
    struct user_regs_struct regs;
    static int mmap_called = 0;
    while (1) {
        
        wait(&status);
        
        if (WIFEXITED(status)) {
            break;
        }

        ptrace(PTRACE_GETREGS, child, NULL, &regs);
        long syscall = regs.orig_rax; //system call id on linux
        sys_counter[syscall]++;

        if (syscall == SYS_mmap ) {
            if(!mmap_called){
                f_print("Subprocess called 'mmap' for the first time");
                printf("Subprocess called 'mmap' for the first time\n");
            }
            f_print("Subprocess called 'mmap' ");
            
            mmap_called = 1;
       }

        if (syscall == SYS_read || syscall == SYS_write) {
            char msg[256];
            if (syscall == SYS_read) {
                //64bit linux system -> lld
                sprintf(msg, "Subprocess made file access (read) fd=%lld\n", regs.rdi);
                printf("Subprocess made file access (read) fd=%lld\n", regs.rdi);
            } else {
                sprintf(msg, "Subprocess made file access (write) fd=%lld\n", regs.rdi);
                printf("Subprocess made file access (write) fd=%lld\n", regs.rdi);
            }
            
            f_print(msg);
            /*if (syscall == SYS_read) {
                printf("Subprocess made file access (read) fd=%lld\n", regs.rdi);
            } else {
                printf("Subprocess made file access (write) fd=%lld\n", regs.rdi);
            }*/
            
        } else if (syscall == SYS_sendto) {
            f_print("Subprocess used sendto, interaction with a host...");
            printf("Subprocess used sendto, interaction with a host...\n");
        }

        ptrace(PTRACE_SYSCALL, child, 0, 0);
    }
}

void sys_names() {
#include <sys/syscall.h>
    for (int i = 0; i < MAX_SYSCALLS; ++i) 
    {syscall_names[i] = "SYSTEM-CALL ...x...";
    }
    /*use syscall.h for mapping names with indexes e.g SYS_read 0 */
    syscall_names[SYS_read] = "read";
    syscall_names[SYS_write] = "write";
    syscall_names[SYS_open] = "open";
    syscall_names[SYS_close] = "close";
    syscall_names[SYS_execve] = "execve";
    syscall_names[SYS_sendto] = "sendto";
    syscall_names[SYS_mmap] = "mmap";
    syscall_names[SYS_exit] = "exit";
    
    /*merika vasika syscalls*/
}

void make_report() {
    f_print("\n Syscall report:");
    for (int i = 0; i < MAX_SYSCALLS; i++) {
        if (sys_counter[i] > 0) {
            fprintf(report, "[INFO] %s (%d) , %lu times\n",
                syscall_names[i], i, sys_counter[i]);
        }
    }
    f_print("Report ended.");
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <execetable>\n", argv[0]);
        return 1;
    }

    const char *executable_file = argv[1];
    

    report = fopen("report.txt", "w");
    f_print("Application started.");
    
    hash_comp(executable_file);
    printf("Initialized data structures\nRunning...\n");


    static_analysis(executable_file);
    sys_names();
    

    pid_t pid = fork();
    if (pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL); /*child asks parent to trace it*/
        execl(executable_file, executable_file, NULL);
        perror("exec failed");
        exit(1);
    } else {
        ptrace(PTRACE_SYSCALL, pid, 0, 0);/*stop */
        sys_call_tracking(pid);
    }

    
    make_report();
    
    printf("Subprocess exited\nStored report to 'report.txt'\n");
    fclose(report);
    return 0;
}

