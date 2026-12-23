
int __init_tp(void *p)

{
  size_t sVar1;
  int iVar2;
  int *piVar3;
  byte in_xer_so;
  
                    /* Unresolved local var: pthread_t td@[???]
                       Unresolved local var: int r@[???] */
  *(void **)p = p;
  iVar2 = __set_thread_area((int)p + 0x7070);
  if (iVar2 < 0) {
    iVar2 = -1;
  }
  else {
    if (iVar2 < 1) {
      __libc.can_do_threads = '\x01';
    }
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
    *(undefined4 *)((int)p + 0x18) = 2;
    piVar3 = &__thread_list_lock;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      piVar3 = (int *)0xfff5c53c;
    }
    *(int **)((int)p + 0x10) = piVar3;
    *(undefined4 *)((int)p + 0x58) = 0xa3bc0;
    *(int *)((int)p + 0x44) = (int)p + 0x44;
    sVar1 = __sysinfo;
    *(void **)((int)p + 4) = p;
    *(size_t *)((int)p + 0xc) = sVar1;
    iVar2 = 0;
    *(void **)((int)p + 8) = p;
  }
  return iVar2;
}

