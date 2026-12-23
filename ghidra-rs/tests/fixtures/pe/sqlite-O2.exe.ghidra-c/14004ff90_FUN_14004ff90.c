
void FUN_14004ff90(longlong param_1,ulonglong *param_2)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  int iVar4;
  
  if (param_2 == (ulonglong *)0x0) {
    return;
  }
  puVar1 = (ulonglong *)param_2[7];
  if (puVar1 != (ulonglong *)0x0) {
    uVar2 = param_2[8];
    *puVar1 = uVar2;
    if (uVar2 != 0) {
      *(ulonglong **)(uVar2 + 0x38) = puVar1;
    }
    param_2[7] = 0;
  }
  if ((char *)param_2[9] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[9]);
  }
  if ((int *)param_2[2] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[2]);
  }
  if ((int *)param_2[3] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[3]);
  }
  if ((char *)param_2[6] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[6]);
  }
  if ((char *)param_2[5] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[5]);
  }
  puVar3 = (undefined8 *)*param_2;
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_140050069:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_140050069;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050069;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
    }
  }
  puVar3 = (undefined8 *)param_2[1];
  if (puVar3 == (undefined8 *)0x0) {
LAB_140050109:
    if (param_1 == 0) goto LAB_140050146;
  }
  else {
    if (param_1 == 0) {
LAB_1400500dd:
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
      goto LAB_140050109;
    }
    if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_1400500dd;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400500dd;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
    }
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)param_2);
    return;
  }
  if (*(ulonglong **)(param_1 + 0x1f0) <= param_2) {
LAB_140050146:
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(param_2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x000140050174. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(param_2);
    return;
  }
  if (param_2 < *(ulonglong **)(param_1 + 0x1e0)) {
    if (param_2 < *(ulonglong **)(param_1 + 0x1e8)) goto LAB_140050146;
    *param_2 = *(ulonglong *)(param_1 + 0x1c8);
    *(ulonglong **)(param_1 + 0x1c8) = param_2;
  }
  else {
    *param_2 = *(ulonglong *)(param_1 + 0x1d8);
    *(ulonglong **)(param_1 + 0x1d8) = param_2;
  }
  return;
}

