
int __munmap(void *start,size_t len)

{
  long lVar1;
  byte in_cr0;
  
  dummy();
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    start = (void *)-(int)start;
  }
  lVar1 = __syscall_ret((unsigned_long)start);
  return lVar1;
}

