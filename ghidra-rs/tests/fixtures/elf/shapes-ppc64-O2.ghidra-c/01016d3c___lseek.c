
off_t __lseek(int fd,off_t offset,int whence)

{
  long lVar1;
  off_t oVar2;
  byte in_cr0;
  off_t oStack_10;
  
                    /* Unresolved local var: off_t result@[???] */
  lVar1 = (long)fd;
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    lVar1 = -lVar1;
  }
  lVar1 = FUN_01013e78(lVar1,offset >> 0x20,offset,&oStack_10,(long)whence);
  oVar2 = -1;
  if (lVar1 == 0) {
    oVar2 = oStack_10;
  }
  return oVar2;
}

