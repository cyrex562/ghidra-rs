
int _munmap(void *start,size_t len)

{
  long lVar1;
  byte in_cr0;
  
                    /* local function entry for global function munmap at {@address 01017d48} */
  dummy();
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    start = (void *)-(long)start;
  }
  lVar1 = ___syscall_ret((unsigned_long)start);
  return (int)lVar1;
}

