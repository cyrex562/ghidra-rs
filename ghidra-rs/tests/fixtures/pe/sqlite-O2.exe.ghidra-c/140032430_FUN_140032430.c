
void FUN_140032430(longlong *param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  
  puVar1 = (undefined8 *)param_1[0x16];
  if (puVar1 == (undefined8 *)0x0) goto LAB_1400324c0;
  lVar3 = *param_1;
  if (lVar3 != 0) {
    if (*(longlong *)(lVar3 + 0x300) != 0) {
      FUN_14001cf80(lVar3,(ulonglong)puVar1);
      goto LAB_1400324c0;
    }
    if (puVar1 < *(undefined8 **)(lVar3 + 0x1f0)) {
      if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar1) {
        *puVar1 = *(undefined8 *)(lVar3 + 0x1d8);
        *(undefined8 **)(lVar3 + 0x1d8) = puVar1;
        goto LAB_1400324c0;
      }
      if (*(undefined8 **)(lVar3 + 0x1e8) <= puVar1) {
        *puVar1 = *(undefined8 *)(lVar3 + 0x1c8);
        *(undefined8 **)(lVar3 + 0x1c8) = puVar1;
        goto LAB_1400324c0;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(puVar1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar1);
LAB_1400324c0:
  lVar3 = FUN_140020970(*param_1,param_2);
  param_1[0x16] = lVar3;
  return;
}

