
/* WARNING: Removing unreachable block (ram,0x0023b2ac) */
/* WARNING: Removing unreachable block (ram,0x0023b2c8) */

int fstatat64(int __fd,char *__file,stat64 *__buf,int __flag)

{
  int iVar1;
  
  iVar1 = __fxstatat64(3,__fd,__file,__buf,__flag);
  return iVar1;
}

