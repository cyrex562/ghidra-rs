
void FUN_1400978a0(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  
  puVar1 = (undefined8 *)param_2[4];
  if (puVar1 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_1400978fb:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_1400978fb;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400978fb;
        *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar1;
      }
      else {
        *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar1;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
    }
  }
  puVar1 = (undefined8 *)param_2[6];
  if (puVar1 == (undefined8 *)0x0) {
LAB_14009799b:
    if (param_1 == 0) goto LAB_1400979d8;
  }
  else {
    if (param_1 == 0) {
LAB_14009796f:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
      goto LAB_14009799b;
    }
    if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_14009796f;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_14009796f;
        *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar1;
      }
      else {
        *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar1;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
    }
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)param_2);
    return;
  }
  if (*(undefined8 **)(param_1 + 0x1f0) <= param_2) {
LAB_1400979d8:
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(param_2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x000140097a06. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400979d8;
    *param_2 = *(undefined8 *)(param_1 + 0x1c8);
    *(undefined8 **)(param_1 + 0x1c8) = param_2;
  }
  else {
    *param_2 = *(undefined8 *)(param_1 + 0x1d8);
    *(undefined8 **)(param_1 + 0x1d8) = param_2;
  }
  return;
}

