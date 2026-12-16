
int do_getaffinity(pid_t tid,size_t size,cpu_set_t *set)

{
  uint uVar1;
  byte in_cr0;
  
                    /* Unresolved local var: long ret@[???] */
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    tid = -tid;
  }
  uVar1 = tid;
  if ((-1 < tid) && (uVar1 = 0, (uint)tid < size)) {
    fastMemset((____u8)((int)set->__bits + tid),0,size - tid);
  }
  return uVar1;
}

