
int __lsysinfo(sysinfo *info)

{
  long lVar1;
  byte in_cr0;
  
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    info = (sysinfo *)-(int)info;
  }
  lVar1 = __syscall_ret((unsigned_long)info);
  return lVar1;
}

