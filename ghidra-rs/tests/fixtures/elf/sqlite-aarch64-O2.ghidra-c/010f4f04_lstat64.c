
int lstat64(char *file,stat64 *buf)

{
  int iVar1;
  
  iVar1 = __lxstat64(0,file,(stat64 *)buf);
  return iVar1;
}

