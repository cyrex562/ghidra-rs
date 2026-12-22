
/* WARNING: Removing unreachable block (ram,0x0023b1f4) */
/* WARNING: Removing unreachable block (ram,0x0023b208) */

int stat(char *__file,stat *__buf)

{
  int iVar1;
  
  iVar1 = __xstat(3,__file,__buf);
  return iVar1;
}

