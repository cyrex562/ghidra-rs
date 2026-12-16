
int __stdio_close(FILE *f)

{
  unsigned_long r;
  long lVar1;
  byte in_cr0;
  
  r = dummy(f->fd);
                    /* Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r0@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    r = -r;
  }
  lVar1 = __syscall_ret(r);
  return lVar1;
}

