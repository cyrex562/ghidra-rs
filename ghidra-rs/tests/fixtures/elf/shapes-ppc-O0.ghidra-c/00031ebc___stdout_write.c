
size_t __stdout_write(FILE *f,uchar *buf,size_t len)

{
  int iVar1;
  size_t sVar2;
  byte in_xer_so;
  
                    /* Unresolved local var: winsize wsz@[???] */
  f->write = __stdio_write;
  if ((f->flags & 0x40) == 0) {
    iVar1 = f->fd;
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)]
                       Unresolved local var: long r4@[???] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar1 = -iVar1;
    }
    if (iVar1 != 0) {
      f->lbf = -1;
    }
  }
  sVar2 = __stdio_write(f,buf,len);
  return sVar2;
}

