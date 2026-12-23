
int fstat64(int fd,stat64 *buf)

{
  int iVar1;
  
  iVar1 = __fxstat64(0,fd,(stat64 *)buf);
  return iVar1;
}

