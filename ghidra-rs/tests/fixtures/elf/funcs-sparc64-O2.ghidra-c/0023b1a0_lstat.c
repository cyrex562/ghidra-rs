
/* WARNING: Removing unreachable block (ram,0x0023b1a0) */
/* WARNING: Removing unreachable block (ram,0x0023b1b4) */

int lstat(char *__file,stat *__buf)

{
  int iVar1;
  
  iVar1 = __lxstat(3,__file,__buf);
  return iVar1;
}

