
/* WARNING: Removing unreachable block (ram,0x0023b210) */
/* WARNING: Removing unreachable block (ram,0x0023b224) */

int stat64(char *__file,stat64 *__buf)

{
  int iVar1;
  
  iVar1 = __xstat64(3,__file,__buf);
  return iVar1;
}

