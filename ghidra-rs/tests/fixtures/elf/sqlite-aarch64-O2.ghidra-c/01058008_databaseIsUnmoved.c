
int databaseIsUnmoved(long param_1)

{
  int iVar1;
  int iVar2;
  long lVar3;
  int local_14;
  
  local_14 = 0;
  if ((*(char *)(param_1 + 0x10) == '\0') && (*(int *)(param_1 + 0x20) != 0)) {
    lVar3 = **(long **)(param_1 + 0x48);
    if ((lVar3 != 0) &&
       (iVar2 = (**(code **)(lVar3 + 0x50))(*(long **)(param_1 + 0x48),0x14,&local_14), iVar2 != 0xc
       )) {
      iVar1 = 0x408;
      if (local_14 == 0 || iVar2 != 0) {
        iVar1 = iVar2;
      }
      return iVar1;
    }
  }
  return 0;
}

