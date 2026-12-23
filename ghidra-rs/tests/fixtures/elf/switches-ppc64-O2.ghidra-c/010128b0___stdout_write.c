
size_t __stdout_write(FILE *f,uchar *buf,size_t len)

{
  long lVar1;
  size_t sVar2;
  long in_r12;
  byte in_xer_so;
  
                    /* Unresolved local var: winsize wsz@[???] */
  f->write = (_func_size_t_FILE_ptr_uchar_ptr_size_t *)(in_r12 + 0xbc);
  if ((f->flags & 0x40) == 0) {
    lVar1 = (long)f->fd;
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r3@[DW_OP_reg3(r3)] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      lVar1 = -lVar1;
    }
    if (lVar1 != 0) {
      f->lbf = -1;
    }
  }
  sVar2 = FUN_01012974(f,buf,len);
  return sVar2;
}

