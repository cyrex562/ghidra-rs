
int ___stdio_close(FILE *f)

{
  int iVar1;
  unsigned_long r;
  long lVar2;
  byte in_cr0;
  
                    /* local function entry for global function __stdio_close at {@address 01013e58}
                        */
  iVar1 = dummy(f->fd);
  r = (unsigned_long)iVar1;
                    /* Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r0@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    r = -r;
  }
  lVar2 = ___syscall_ret(r);
  return (int)lVar2;
}

