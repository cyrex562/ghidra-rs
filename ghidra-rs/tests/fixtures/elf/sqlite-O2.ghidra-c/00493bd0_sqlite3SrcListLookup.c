
long sqlite3SrcListLookup(long *param_1,long param_2)

{
  int *piVar1;
  int iVar2;
  long lVar3;
  
  lVar3 = sqlite3LocateTableItem(param_1,0,param_2 + 8);
  if (*(long *)(param_2 + 0x28) != 0) {
    if ((*param_1 == 0) || (*(long *)(*param_1 + 0x2f8) == 0)) {
      piVar1 = (int *)(*(long *)(param_2 + 0x28) + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) {
        *(long *)(param_2 + 0x28) = lVar3;
        goto joined_r0x00493c3d;
      }
    }
    deleteTable();
  }
  *(long *)(param_2 + 0x28) = lVar3;
joined_r0x00493c3d:
  if (lVar3 != 0) {
    *(int *)(lVar3 + 0x2c) = *(int *)(lVar3 + 0x2c) + 1;
    if ((*(byte *)(param_2 + 0x45) & 2) == 0) {
      return lVar3;
    }
    iVar2 = sqlite3IndexedByLookup(param_1,param_2 + 8);
    if (iVar2 == 0) {
      return lVar3;
    }
  }
  return 0;
}

