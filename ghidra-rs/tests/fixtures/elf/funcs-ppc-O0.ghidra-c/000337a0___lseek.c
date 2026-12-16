
off_t __lseek(int fd,off_t offset,int whence)

{
  long lVar1;
  byte in_cr0;
  undefined4 local_10;
  undefined4 local_c;
  
                    /* Unresolved local var: off_t result@[???] */
                    /* Unresolved local var: long r6@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r7@[DW_OP_reg7(r7)]
                       Unresolved local var: long r4@[DW_OP_reg4(r4)]
                       Unresolved local var: long r5@[DW_OP_reg8(r8)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    fd = -fd;
  }
  lVar1 = __syscall_ret(fd);
  if (lVar1 != 0) {
    local_10 = 0xffffffff;
    local_c = 0xffffffff;
  }
  return CONCAT44(local_10,local_c);
}

