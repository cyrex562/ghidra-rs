
void * __copy_tls(uchar *mem)

{
  int iVar1;
  uchar *puVar2;
  tls_module *ptVar3;
  uchar *puVar4;
  
                    /* Unresolved local var: uintptr_t * dtv@[???]
                       Unresolved local var: pthread_t td@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: tls_module * p@[???] */
  iVar1 = ~__libc.tls_cnt * 4 + __libc.tls_size;
  puVar4 = mem + (__libc.tls_align - 1 & 0xffffff90U - (int)mem);
  if (__libc.tls_head != (tls_module *)0x0) {
    puVar2 = mem + __libc.tls_size + __libc.tls_cnt * -4 + -4;
    ptVar3 = __libc.tls_head;
    do {
      puVar2 = puVar2 + 4;
      *(uchar **)puVar2 = puVar4 + ptVar3->offset + 0x8070;
      memcpyFast(puVar4 + ptVar3->offset + 0x70,ptVar3->image,ptVar3->len);
      ptVar3 = ptVar3->next;
    } while (ptVar3 != (tls_module *)0x0);
  }
  *(size_t *)(mem + iVar1) = __libc.tls_cnt;
  *(uchar **)(puVar4 + 0x6c) = mem + iVar1;
  return puVar4;
}

