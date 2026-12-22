
/* WARNING: Removing unreachable block (ram,0x001018ac) */
/* WARNING: Removing unreachable block (ram,0x001018f0) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong table_lookup(ulonglong param_1)

{
  int iVar1;
  longlong lVar2;
  
  iVar1 = *(int *)(table_lookup + (param_1 & 7) * 4);
  lVar2 = table_lookup + *(int *)(table_lookup + (param_1 & 3) * 4);
  FUN_001018f0(lVar2);
  return (longlong)(iVar1 + (int)lVar2);
}

