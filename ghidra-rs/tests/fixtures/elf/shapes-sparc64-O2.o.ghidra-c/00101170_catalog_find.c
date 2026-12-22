
/* WARNING: Removing unreachable block (ram,0x001011c4) */
/* WARNING: Removing unreachable block (ram,0x00101170) */
/* WARNING: Removing unreachable block (ram,0x001011ac) */
/* WARNING: Removing unreachable block (ram,0x00101194) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong catalog_find(undefined8 param_1)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  
  lVar2 = catalog_find;
  lVar1 = catalog_find;
  FUN_00101194(catalog_find,param_1);
  if ((int)lVar1 == 0) {
    iVar3 = 0;
  }
  else {
    lVar1 = lVar2 + 0x18;
    FUN_001011ac(lVar1,param_1);
    if ((int)lVar1 == 0) {
      iVar3 = 1;
    }
    else {
      lVar2 = lVar2 + 0x30;
      FUN_001011c4(lVar2,param_1);
      iVar3 = -1;
      if ((int)lVar2 == 0) {
        iVar3 = 2;
      }
    }
  }
  return (longlong)iVar3;
}

