
void FUN_140051c20(undefined8 *param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  undefined8 *puVar4;
  
  puVar4 = (undefined8 *)*param_1;
LAB_140051c48:
  if (puVar4 == (undefined8 *)0x0) {
    *param_1 = 0;
    *(undefined4 *)(param_1 + 6) = 0x10000;
    param_1[5] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    return;
  }
  puVar1 = (undefined8 *)*puVar4;
  lVar2 = param_1[1];
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar4);
      puVar4 = puVar1;
      goto LAB_140051c48;
    }
    if (*(undefined8 **)(lVar2 + 0x1f0) <= puVar4) goto LAB_140051c90;
    if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar4) {
      *puVar4 = *(undefined8 *)(lVar2 + 0x1d8);
      *(undefined8 **)(lVar2 + 0x1d8) = puVar4;
      puVar4 = puVar1;
      goto LAB_140051c48;
    }
    if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar4) {
      *puVar4 = *(undefined8 *)(lVar2 + 0x1c8);
      *(undefined8 **)(lVar2 + 0x1c8) = puVar4;
      puVar4 = puVar1;
      goto LAB_140051c48;
    }
  }
LAB_140051c90:
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(puVar4);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar4);
  puVar4 = puVar1;
  goto LAB_140051c48;
}

