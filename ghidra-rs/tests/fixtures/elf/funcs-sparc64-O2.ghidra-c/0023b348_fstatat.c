
/* WARNING: Removing unreachable block (ram,0x0023b348) */
/* WARNING: Removing unreachable block (ram,0x0023b364) */

int fstatat(int __fd,char *__file,stat *__buf,int __flag)

{
  int iVar1;
  
  iVar1 = __fxstatat(3,__fd,__file,__buf,__flag);
  return iVar1;
}

