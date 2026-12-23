
/* WARNING: Removing unreachable block (ram,0x000108f0) */
/* WARNING: Removing unreachable block (ram,0x00010930) */

undefined8 table_lookup(uint param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = table_lookup;
  iVar3 = *(int *)(table_lookup + (param_1 & 7) * 4);
  iVar2 = *(int *)(table_lookup + (param_1 & 3) * 4);
  FUN_00010930(iVar2);
  return CONCAT44(iVar1,iVar2 + iVar3);
}

