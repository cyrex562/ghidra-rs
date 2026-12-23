
off_t _lseek(int fd,off_t offset,int whence)

{
  unsigned_long r;
  long lVar1;
  off_t oVar2;
  byte in_cr0;
  off_t local_10;
  
                    /* local function entry for global function lseek at {@address 010156cc} */
  r = (unsigned_long)fd;
                    /* Unresolved local var: long r6@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[DW_OP_reg5(r5)]
                       Unresolved local var: long r7@[DW_OP_reg7(r7)]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    r = -r;
  }
  lVar1 = ___syscall_ret(r);
  oVar2 = -1;
  if (lVar1 == 0) {
    oVar2 = local_10;
  }
  return oVar2;
}

