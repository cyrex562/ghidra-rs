
void FUN_1400117e0(longlong *param_1)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  undefined8 *puVar4;
  
  lVar1 = *param_1;
  puVar4 = (undefined8 *)FUN_140020970(lVar1);
  if (*(char *)(lVar1 + 0x67) != '\0') {
    if (puVar4 == (undefined8 *)0x0) {
      return;
    }
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)puVar4);
      return;
    }
    if (puVar4 < *(undefined8 **)(lVar1 + 0x1f0)) {
      if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar4) {
        *puVar4 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined8 **)(lVar1 + 0x1d8) = puVar4;
        return;
      }
      if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar4) {
        *puVar4 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined8 **)(lVar1 + 0x1c8) = puVar4;
        return;
      }
    }
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(puVar4);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar4);
    return;
  }
  *(int *)(param_1 + 6) = (int)param_1[6] + 1;
  puVar2 = (undefined8 *)param_1[1];
  if (puVar2 != (undefined8 *)0x0) {
    if (*(longlong *)(lVar1 + 0x300) == 0) {
      if (puVar2 < *(undefined8 **)(lVar1 + 0x1f0)) {
        if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar2) {
          *puVar2 = *(undefined8 *)(lVar1 + 0x1d8);
          *(undefined8 **)(lVar1 + 0x1d8) = puVar2;
          goto LAB_140011910;
        }
        if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar2) {
          *puVar2 = *(undefined8 *)(lVar1 + 0x1c8);
          *(undefined8 **)(lVar1 + 0x1c8) = puVar2;
          goto LAB_140011910;
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(puVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar2);
    }
    else {
      FUN_14001cf80(lVar1,(ulonglong)puVar2);
    }
  }
LAB_140011910:
  param_1[1] = (longlong)puVar4;
  *(undefined4 *)(param_1 + 3) = 1;
  param_1[0x2f] = 0;
  return;
}

