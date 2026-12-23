
void FUN_140032b50(longlong *param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  
  if ((*(byte *)((longlong)param_1 + 9) & 0x24) != 0) {
    FUN_140032c20(param_1);
  }
  if ((int)param_1[4] == 0) goto LAB_140032be7;
  puVar1 = (undefined8 *)param_1[3];
  lVar2 = param_1[5];
  if (lVar2 == 0) {
LAB_140032baf:
    if (puVar1 != (undefined8 *)0x0) {
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
  }
  else if (*(longlong *)(lVar2 + 0x300) == 0) {
    if (*(undefined8 **)(lVar2 + 0x1f0) <= puVar1) goto LAB_140032baf;
    if (puVar1 < *(undefined8 **)(lVar2 + 0x1e0)) {
      if (puVar1 < *(undefined8 **)(lVar2 + 0x1e8)) goto LAB_140032baf;
      *puVar1 = *(undefined8 *)(lVar2 + 0x1c8);
      *(undefined8 **)(lVar2 + 0x1c8) = puVar1;
    }
    else {
      *puVar1 = *(undefined8 *)(lVar2 + 0x1d8);
      *(undefined8 **)(lVar2 + 0x1d8) = puVar1;
    }
  }
  else {
    FUN_14001cf80(lVar2,(ulonglong)puVar1);
  }
  *(undefined4 *)(param_1 + 4) = 0;
LAB_140032be7:
  param_1[2] = 0;
  return;
}

