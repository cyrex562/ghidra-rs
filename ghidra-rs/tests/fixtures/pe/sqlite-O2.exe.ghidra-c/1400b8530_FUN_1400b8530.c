
void FUN_1400b8530(longlong param_1,undefined8 *param_2)

{
  int iVar1;
  
  FUN_14004e370((uint *)(*(longlong *)(*(longlong *)(param_1 + 0x20) + 0x38) + 0x38),
                (byte *)"sqlite_returning",0);
  if ((int *)param_2[1] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[1]);
  }
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)param_2);
    return;
  }
  if (*(undefined8 **)(param_1 + 0x1f0) <= param_2) {
LAB_1400b85a5:
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)(param_2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x0001400b85d2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_14011ca50)(param_2);
    return;
  }
  if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400b85a5;
    *param_2 = *(undefined8 *)(param_1 + 0x1c8);
    *(undefined8 **)(param_1 + 0x1c8) = param_2;
  }
  else {
    *param_2 = *(undefined8 *)(param_1 + 0x1d8);
    *(undefined8 **)(param_1 + 0x1d8) = param_2;
  }
  return;
}

