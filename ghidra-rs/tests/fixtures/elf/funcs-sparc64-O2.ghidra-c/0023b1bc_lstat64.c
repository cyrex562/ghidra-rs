
/* WARNING: Removing unreachable block (ram,0x0023b1bc) */
/* WARNING: Removing unreachable block (ram,0x0023b1d0) */

int lstat64(char *__file,stat64 *__buf)

{
  int iVar1;
  
  iVar1 = __lxstat64(3,__file,__buf);
  return iVar1;
}

