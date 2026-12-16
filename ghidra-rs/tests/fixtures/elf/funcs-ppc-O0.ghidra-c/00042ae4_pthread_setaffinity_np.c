
int pthread_setaffinity_np(pthread_t td,size_t size,cpu_set_t *set)

{
  int iVar1;
  byte in_cr0;
  
  iVar1 = td->tid;
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r5@[DW_OP_reg5(r5)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    iVar1 = -iVar1;
  }
  return -iVar1;
}

