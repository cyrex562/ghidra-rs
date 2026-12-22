
/* WARNING: Removing unreachable block (ram,0x0023b1d8) */
/* WARNING: Removing unreachable block (ram,0x0023b1ec) */

int fstat(int __fd,stat *__buf)

{
  int iVar1;
  
  iVar1 = __fxstat(3,__fd,__buf);
  return iVar1;
}

