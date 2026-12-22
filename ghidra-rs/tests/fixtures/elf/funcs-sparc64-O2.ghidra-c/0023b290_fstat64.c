
/* WARNING: Removing unreachable block (ram,0x0023b290) */
/* WARNING: Removing unreachable block (ram,0x0023b2a4) */

int fstat64(int __fd,stat64 *__buf)

{
  int iVar1;
  
  iVar1 = __fxstat64(3,__fd,__buf);
  return iVar1;
}

