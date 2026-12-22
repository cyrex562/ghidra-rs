
/* WARNING: Removing unreachable block (ram,0x0043e078) */
/* WARNING: Removing unreachable block (ram,0x0043e08c) */

int fstat(int __fd,stat *__buf)

{
  int iVar1;
  
  iVar1 = __fxstat(3,__fd,__buf);
  return iVar1;
}

