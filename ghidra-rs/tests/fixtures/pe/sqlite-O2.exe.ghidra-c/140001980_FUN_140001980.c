
void FUN_140001980(longlong param_1,ulonglong *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  
  if (param_2 == (ulonglong *)0x0) {
    return;
  }
  if (*(char *)((longlong)param_2 + 0x12) != '\0') {
    return;
  }
  FUN_140055960(param_1,(undefined8 *)param_2[7]);
  puVar1 = (undefined8 *)*param_2;
  if (puVar1 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_1400019f7:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_1400019f7;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400019f7;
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
  puVar1 = (undefined8 *)param_2[1];
  if (puVar1 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_140001a6b:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_140001a6b;
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001a6b;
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
  if ((char *)param_2[3] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[3]);
  }
  FUN_1400509d0(param_1,(ulonglong *)param_2[4]);
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(ulonglong **)(param_1 + 0x1f0)) {
      if (param_2 < *(ulonglong **)(param_1 + 0x1e0)) {
        if (param_2 < *(ulonglong **)(param_1 + 0x1e8)) goto LAB_140001af1;
        *param_2 = *(ulonglong *)(param_1 + 0x1c8);
        *(ulonglong **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(ulonglong *)(param_1 + 0x1d8);
        *(ulonglong **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_140001af1:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140001b1f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

