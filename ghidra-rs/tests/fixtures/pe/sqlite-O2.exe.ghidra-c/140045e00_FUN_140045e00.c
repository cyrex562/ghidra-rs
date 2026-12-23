
ulonglong FUN_140045e00(byte *param_1)

{
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  int local_1c;
  
  local_1c = 0;
  if (*param_1 == 4) {
    uVar3 = (ulonglong)*(uint *)(param_1 + 4);
  }
  else {
    *param_1 = 1;
    if ((DAT_14011cbb8 != (code *)0x0) && (iVar2 = (*DAT_14011cbb8)(0x19a), iVar2 != 0)) {
      return 10;
    }
    uVar3 = FUN_140045ed0(param_1,*(byte **)(param_1 + 0x18),*(longlong *)(param_1 + 0x48),0,
                          &local_1c);
    if ((int)uVar3 == 0) {
      lVar1 = *(longlong *)(param_1 + 0x18);
      if (lVar1 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(lVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar1);
      }
      param_1[0x18] = 0;
      param_1[0x19] = 0;
      param_1[0x1a] = 0;
      param_1[0x1b] = 0;
      param_1[0x1c] = 0;
      param_1[0x1d] = 0;
      param_1[0x1e] = 0;
      param_1[0x1f] = 0;
      if (local_1c == 0) {
        if (*(int *)(param_1 + 4) == 0) {
          return 0;
        }
      }
      else {
        *(int *)(param_1 + 4) = local_1c;
      }
      uVar3 = 0;
      if (*param_1 == 0) {
        *param_1 = 2;
      }
    }
  }
  return uVar3;
}

