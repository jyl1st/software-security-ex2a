/* ret2shellcode —— 现代环境（Ubuntu 22.04 / NX 生效）下的等价样本
 *
 * 背景：CTF-wiki 的经典样本把 shellcode 写进 .bss 的 buf2 再跳过去执行，
 * 前提是 .bss 所在页可执行。现代内核按 ELF 段权限做 NX，.bss 只有 rw-，
 * 经典样本在本机会直接 SIGSEGV。
 *
 * 这个等价样本保留原题的结构（gets 栈溢出 + strncpy 到 buf2），
 * 只增加一步：程序自己在运行时用 mprotect() 把 buf2 所在页改成 RWX。
 * 这样"跳到 buf2 执行 shellcode"在现代系统上才成立，正是 wiki "另一个例子" 的思路。
 *
 * 编译:
 *   gcc -m64 -g -fno-stack-protector -no-pie -z noexecstack \
 *       -o ret2shellcode ret2shellcode.c
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>

char buf2[0x100];

int main(void)
{
    char buf[0x100];

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    puts("No system for you this time !!!");

    /* 把 buf2 所在的内存页改成可读可写可执行。
       没有这一步，下面 ret 到 buf2 会触发 NX 段错误。 */
    mprotect((void *)((uintptr_t)buf2 & ~0xfffUL), 0x1000,
             PROT_READ | PROT_WRITE | PROT_EXEC);

    gets(buf);                  /* 漏洞：不检查输入长度 */
    strncpy(buf2, buf, 0x100);  /* 把前 0x100 字节抄进已可执行的 buf2 */
    puts("bye bye ~");
    return 0;
}
