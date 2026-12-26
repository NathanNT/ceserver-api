/* Included before every file of ceserver when it is built with musl. */
#ifndef CESERVER_KIT_PORT_H
#define CESERVER_KIT_PORT_H
#include <elf.h>
#include <netinet/in.h>
#include <asm/ptrace.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef lseek64
#define lseek64 lseek
#endif

/* ceserver looks these up at run time and keeps them in variables of the same
 * name. A static program finds nothing, and reads /proc/<pid>/mem instead. */
#define process_vm_readv ceserver_vm_readv
#define process_vm_writev ceserver_vm_writev

/* Names of the registers of a 32-bit program, from the 32-bit <asm/ptrace.h> */
#define ARM_r0 uregs[0]
#define ARM_r1 uregs[1]
#define ARM_r2 uregs[2]
#define ARM_r3 uregs[3]
#define ARM_sp uregs[13]
#define ARM_lr uregs[14]
#define ARM_pc uregs[15]
#define ARM_cpsr uregs[16]
#define ARM_ORIG_r0 uregs[17]

/* ceserver binds to every interface. For a test over USB, the phone itself is enough. */
static inline int kit_bind(int fd, const struct sockaddr *address, socklen_t length) {
  if (address->sa_family == AF_INET && length >= sizeof(struct sockaddr_in)) {
    struct sockaddr_in local = *(const struct sockaddr_in *)address;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return bind(fd, (struct sockaddr *)&local, sizeof local);
  }
  return bind(fd, address, length);
}
#define bind kit_bind
#endif
