
void FUN_1400509d0(longlong param_1,ulonglong *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  
  if (param_2 == (ulonglong *)0x0) {
    return;
  }
  if (0 < (int)param_2[1]) {
    lVar3 = 0;
    lVar4 = 0;
    do {
      puVar1 = *(undefined8 **)(*param_2 + lVar3);
      if (puVar1 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_140050a70:
          if (DAT_14011ca28 != 0) {
            iVar2 = (*DAT_14011ca60)(puVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar1);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_140050a70;
          if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050a70;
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
      lVar4 = lVar4 + 1;
      lVar3 = lVar3 + 0x10;
    } while (lVar4 < (int)param_2[1]);
  }
  puVar1 = (undefined8 *)*param_2;
  if (puVar1 == (undefined8 *)0x0) {
LAB_140050b40:
    if (param_1 == 0) goto LAB_140050b81;
  }
  else {
    if (param_1 == 0) {
LAB_140050b14:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
      goto LAB_140050b40;
    }
    if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_140050b14;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050b14;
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
  if (*(ulonglong **)(param_1 + 0x1f0) <= param_2) {
LAB_140050b81:
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(param_2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x000140050bb3. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(param_2);
    return;
  }
  if (param_2 < *(ulonglong **)(param_1 + 0x1e0)) {
    if (param_2 < *(ulonglong **)(param_1 + 0x1e8)) goto LAB_140050b81;
    *param_2 = *(ulonglong *)(param_1 + 0x1c8);
    *(ulonglong **)(param_1 + 0x1c8) = param_2;
  }
  else {
    *param_2 = *(ulonglong *)(param_1 + 0x1d8);
    *(ulonglong **)(param_1 + 0x1d8) = param_2;
  }
  return;
}

