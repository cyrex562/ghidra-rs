
int __stdio_close(FILE *f)

{
  int iVar2;
  long lVar1;
  byte in_cr0;
  
  iVar2 = dummy(f->fd);
  lVar1 = (long)iVar2;
                    /* Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r0@[???] */
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    lVar1 = -lVar1;
  }
  iVar2 = FUN_010123d8(lVar1);
  return iVar2;
}

