
undefined4 FUN_14000faa0(longlong *param_1,int param_2,int param_3)

{
  undefined4 uVar1;
  longlong lVar2;
  int iVar3;
  undefined4 local_1c;
  
  if (param_2 != 99) {
    uVar1 = *(undefined4 *)((longlong)param_1 + (longlong)param_2 * 4 + 0xdc);
    if (param_3 == 0) {
      return uVar1;
    }
    *(undefined4 *)((longlong)param_1 + (longlong)param_2 * 4 + 0xdc) = 0;
    return uVar1;
  }
  lVar2 = *param_1;
  local_1c = 0;
  *(undefined4 **)(lVar2 + 0x300) = &local_1c;
  FUN_140001be0(lVar2,(longlong)param_1);
  if (*(longlong *)(lVar2 + 0x300) != 0) {
    FUN_14001cf80(lVar2,(ulonglong)param_1);
    goto LAB_14000fb7b;
  }
  if (param_1 < *(longlong **)(lVar2 + 0x1f0)) {
    if (*(longlong **)(lVar2 + 0x1e0) <= param_1) {
      *param_1 = *(longlong *)(lVar2 + 0x1d8);
      *(longlong **)(lVar2 + 0x1d8) = param_1;
      goto LAB_14000fb7b;
    }
    if (*(longlong **)(lVar2 + 0x1e8) <= param_1) {
      *param_1 = *(longlong *)(lVar2 + 0x1c8);
      *(longlong **)(lVar2 + 0x1c8) = param_1;
      goto LAB_14000fb7b;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(param_1);
LAB_14000fb7b:
  *(undefined8 *)(lVar2 + 0x300) = 0;
  return local_1c;
}

