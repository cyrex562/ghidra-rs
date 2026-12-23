
int sched_setaffinity(pid_t tid,size_t size,cpu_set_t *set)

{
  long lVar1;
  byte in_cr0;
  
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r4@[DW_OP_reg4(r4)]
                       Unresolved local var: long r5@[DW_OP_reg5(r5)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    tid = -tid;
  }
  lVar1 = __syscall_ret(tid);
  return lVar1;
}

