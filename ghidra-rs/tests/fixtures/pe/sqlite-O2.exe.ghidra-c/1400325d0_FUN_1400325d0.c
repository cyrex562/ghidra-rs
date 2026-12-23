
void FUN_1400325d0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  longlong lVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  
  if (*(longlong *)(param_2 + 0x10) == 0) {
    return;
  }
  lVar1 = *param_1;
  puVar2 = (undefined8 *)param_1[0x16];
  if (puVar2 == (undefined8 *)0x0) goto LAB_14003266c;
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x300) != 0) {
      FUN_14001cf80(lVar1,(ulonglong)puVar2);
      goto LAB_14003266c;
    }
    if (puVar2 < *(undefined8 **)(lVar1 + 0x1f0)) {
      if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar2) {
        *puVar2 = *(undefined8 *)(lVar1 + 0x1d8);
        *(undefined8 **)(lVar1 + 0x1d8) = puVar2;
        goto LAB_14003266c;
      }
      if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar2) {
        *puVar2 = *(undefined8 *)(lVar1 + 0x1c8);
        *(undefined8 **)(lVar1 + 0x1c8) = puVar2;
        goto LAB_14003266c;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar3 = (*DAT_14011ca60)(puVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar2);
LAB_14003266c:
  puVar2 = *(undefined8 **)(param_2 + 0x10);
  if (puVar2 == (undefined8 *)0x0) {
    param_1[0x16] = 0;
  }
  else {
    lVar4 = FUN_1400d1d60((longlong)puVar2);
    uVar6 = lVar4 + 1;
    if (lVar1 == 0) {
      puVar5 = (undefined8 *)FUN_140002c10(uVar6);
    }
    else {
      puVar5 = FUN_14001cfd0(lVar1,uVar6);
    }
    if (puVar5 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar5,puVar2,uVar6);
    }
    lVar1 = *(longlong *)(param_2 + 0x10);
    param_1[0x16] = (longlong)puVar5;
    if (lVar1 != 0) {
      if (DAT_14011ca28 != 0) {
        iVar3 = (*DAT_14011ca60)(lVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar1);
    }
  }
  *(undefined8 *)(param_2 + 0x10) = 0;
  return;
}

