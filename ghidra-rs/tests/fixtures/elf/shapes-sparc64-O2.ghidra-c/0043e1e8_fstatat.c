
/* WARNING: Removing unreachable block (ram,0x0043e1e8) */
/* WARNING: Removing unreachable block (ram,0x0043e204) */

int fstatat(int __fd,char *__file,stat *__buf,int __flag)

{
  int iVar1;
  
  iVar1 = __fxstatat(3,__fd,__file,__buf,__flag);
  return iVar1;
}

