
int sqlite3SchemaToIndex_part_0(long param_1,long param_2)

{
  long lVar1;
  long *plVar2;
  int iVar3;
  
  if (param_2 == *(long *)(*(long *)(param_1 + 0x20) + 0x18)) {
    return 0;
  }
  iVar3 = 0;
  plVar2 = (long *)(*(long *)(param_1 + 0x20) + 0x38);
  do {
    iVar3 = iVar3 + 1;
    lVar1 = *plVar2;
    plVar2 = plVar2 + 4;
  } while (lVar1 != param_2);
  return iVar3;
}

