
void FUN_140005c40(longlong *param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  
  if ((*(byte *)((longlong)param_1 + 0x1d) & 4) == 0) goto LAB_140005cce;
  puVar1 = (undefined8 *)param_1[1];
  if (puVar1 != (undefined8 *)0x0) {
    lVar2 = *param_1;
    if (lVar2 == 0) {
LAB_140005c98:
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(lVar2 + 0x300) == 0) {
      if (*(undefined8 **)(lVar2 + 0x1f0) <= puVar1) goto LAB_140005c98;
      if (puVar1 < *(undefined8 **)(lVar2 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(lVar2 + 0x1e8)) goto LAB_140005c98;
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
  }
  *(byte *)((longlong)param_1 + 0x1d) = *(byte *)((longlong)param_1 + 0x1d) & 0xfb;
LAB_140005cce:
  *(undefined4 *)(param_1 + 2) = 0;
  *(undefined4 *)(param_1 + 3) = 0;
  param_1[1] = 0;
  return;
}

