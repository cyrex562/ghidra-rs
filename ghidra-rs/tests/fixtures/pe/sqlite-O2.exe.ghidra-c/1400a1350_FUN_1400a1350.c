
void FUN_1400a1350(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong *plVar3;
  ulonglong uVar4;
  
  if (*(char *)(param_2 + 8) != '\0') {
    plVar3 = param_2 + 0x76;
    uVar4 = 0;
    do {
      if (((*plVar3 != 0) && ((*(byte *)(*plVar3 + 0x29) & 8) != 0)) &&
         (puVar1 = (undefined8 *)plVar3[-1], puVar1 != (undefined8 *)0x0)) {
        if (param_1 == 0) {
LAB_1400a13e6:
          if (DAT_14011ca28 != 0) {
            iVar2 = (*DAT_14011ca60)(puVar1);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar1);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_1400a13e6;
          if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400a13e6;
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
      uVar4 = uVar4 + 1;
      plVar3 = plVar3 + 0xc;
    } while (uVar4 < *(byte *)(param_2 + 8));
  }
  FUN_1400aafa0(param_2 + 0xe);
LAB_1400a145b:
  puVar1 = (undefined8 *)param_2[0xb];
  if (puVar1 == (undefined8 *)0x0) goto LAB_1400a150d;
  param_2[0xb] = puVar1[8];
  FUN_1400a62f0(param_1,(longlong)puVar1);
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar1);
      goto LAB_1400a145b;
    }
    if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) goto LAB_1400a14b0;
    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
      *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
      *(undefined8 **)(param_1 + 0x1d8) = puVar1;
      goto LAB_1400a145b;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= puVar1) {
      *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
      *(undefined8 **)(param_1 + 0x1c8) = puVar1;
      goto LAB_1400a145b;
    }
  }
LAB_1400a14b0:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(puVar1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar1);
  goto LAB_1400a145b;
LAB_1400a150d:
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400a154e;
        *param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_1400a154e:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400a1580. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

