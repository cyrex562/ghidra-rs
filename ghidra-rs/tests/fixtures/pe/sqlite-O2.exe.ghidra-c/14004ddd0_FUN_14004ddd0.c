
void FUN_14004ddd0(ulonglong *param_1,longlong param_2,undefined8 *param_3)

{
  int iVar1;
  longlong lVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  
  puVar3 = (undefined8 *)*param_1;
  if (puVar3 != (undefined8 *)0x0) {
    if (param_2 == 0) {
LAB_14004de2f:
      if (DAT_14011ca28 != 0) {
        iVar1 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
    else if (*(longlong *)(param_2 + 0x300) == 0) {
      if (*(undefined8 **)(param_2 + 0x1f0) <= puVar3) goto LAB_14004de2f;
      if (puVar3 < *(undefined8 **)(param_2 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_2 + 0x1e8)) goto LAB_14004de2f;
        *puVar3 = *(undefined8 *)(param_2 + 0x1c8);
        *(undefined8 **)(param_2 + 0x1c8) = puVar3;
      }
      else {
        *puVar3 = *(undefined8 *)(param_2 + 0x1d8);
        *(undefined8 **)(param_2 + 0x1d8) = puVar3;
      }
    }
    else {
      FUN_14001cf80(param_2,(ulonglong)puVar3);
    }
  }
  if (param_3 != (undefined8 *)0x0) {
    lVar2 = FUN_1400d1d60((longlong)param_3);
    uVar4 = lVar2 + 1;
    if (param_2 == 0) {
      puVar3 = (undefined8 *)FUN_140002c10(uVar4);
    }
    else {
      puVar3 = FUN_14001cfd0(param_2,uVar4);
    }
    if (puVar3 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar3,param_3,uVar4);
      goto LAB_14004dea3;
    }
  }
  puVar3 = (undefined8 *)0x0;
LAB_14004dea3:
  *param_1 = (ulonglong)puVar3;
  return;
}

