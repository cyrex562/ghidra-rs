
/* WARNING: Removing unreachable block (ram,0x0043e040) */
/* WARNING: Removing unreachable block (ram,0x0043e054) */

int lstat(char *__file,stat *__buf)

{
  int iVar1;
  
  iVar1 = __lxstat(3,__file,__buf);
  return iVar1;
}

