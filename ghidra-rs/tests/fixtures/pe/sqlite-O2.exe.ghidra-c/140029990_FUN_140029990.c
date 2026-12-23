
int FUN_140029990(longlong param_1)

{
  longlong lVar1;
  int iVar2;
  int iVar3;
  int local_c;
  
  local_c = 0;
  iVar3 = 0;
  if ((*(char *)(param_1 + 0x10) == '\0') && (*(int *)(param_1 + 0x20) != 0)) {
    lVar1 = **(longlong **)(param_1 + 0x48);
    if (lVar1 != 0) {
      iVar2 = (**(code **)(lVar1 + 0x50))(*(longlong **)(param_1 + 0x48),0x14,&local_c);
      iVar3 = 0;
      if (iVar2 != 0xc) {
        iVar3 = 0x408;
        if (local_c == 0) {
          iVar3 = iVar2;
        }
        if (iVar2 != 0) {
          iVar3 = iVar2;
        }
      }
    }
  }
  return iVar3;
}

