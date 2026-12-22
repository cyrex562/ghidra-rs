
/* WARNING: Removing unreachable block (ram,0x004815c4) */
/* WARNING: Removing unreachable block (ram,0x00481570) */
/* WARNING: Removing unreachable block (ram,0x004815ac) */
/* WARNING: Removing unreachable block (ram,0x00481594) */

longlong catalog_find(char *param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00636030,param_1);
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar2 = strcmp(s_washer_00636048,param_1);
      iVar1 = -1;
      if (iVar2 == 0) {
        iVar1 = 2;
      }
    }
  }
  return (longlong)iVar1;
}

