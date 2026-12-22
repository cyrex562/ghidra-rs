
int _sysinfo(sysinfo *info)

{
  long lVar1;
  byte in_cr0;
  
                    /* local function entry for global function sysinfo at {@address 01017c40} */
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    info = (sysinfo *)-(long)info;
  }
  lVar1 = ___syscall_ret((unsigned_long)info);
  return (int)lVar1;
}

