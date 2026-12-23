
void FUN_1400504b0(longlong param_1,int *param_2)

{
  int *piVar1;
  undefined8 *puVar2;
  ulonglong *puVar3;
  int iVar4;
  ulonglong *puVar5;
  int iVar6;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  if (0 < *param_2) {
    puVar5 = (ulonglong *)(param_2 + 0x1a);
    iVar6 = 0;
    do {
      puVar2 = (undefined8 *)puVar5[-0xb];
      if (puVar2 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_140050550:
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(puVar2);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar2);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_140050550;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050550;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar2);
        }
      }
      puVar2 = (undefined8 *)puVar5[-10];
      if (puVar2 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_1400505d0:
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(puVar2);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar2);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_1400505d0;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400505d0;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar2);
        }
      }
      puVar2 = (undefined8 *)puVar5[-9];
      if (puVar2 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_140050650:
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(puVar2);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar2);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_140050650;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050650;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar2);
        }
      }
      if (((puVar5[-4] & 2) != 0) && (puVar2 = (undefined8 *)*puVar5, puVar2 != (undefined8 *)0x0))
      {
        if (param_1 == 0) {
LAB_1400506ca:
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(puVar2);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar2);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar2) goto LAB_1400506ca;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_1400506ca;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar2;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar2);
        }
      }
      if (((puVar5[-4] & 4) != 0) && ((int *)*puVar5 != (int *)0x0)) {
        FUN_140055d40(param_1,(int *)*puVar5);
      }
      puVar3 = (ulonglong *)puVar5[-8];
      if (puVar3 != (ulonglong *)0x0) {
        if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
          piVar1 = (int *)((longlong)puVar3 + 0x2c);
          *piVar1 = *piVar1 + -1;
          if (*piVar1 != 0) goto LAB_14005073d;
        }
        FUN_140054e50(param_1,puVar3);
      }
LAB_14005073d:
      if ((undefined8 *)puVar5[-7] != (undefined8 *)0x0) {
        FUN_140050200(param_1,(undefined8 *)puVar5[-7],1);
      }
      if ((char *)puVar5[-3] != (char *)0x0) {
        FUN_14004fd70(param_1,(char *)puVar5[-3]);
      }
      if ((ulonglong *)puVar5[-2] != (ulonglong *)0x0) {
        FUN_1400509d0(param_1,(ulonglong *)puVar5[-2]);
      }
      iVar6 = iVar6 + 1;
      puVar5 = puVar5 + 0xe;
    } while (iVar6 < *param_2);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(int **)(param_1 + 0x1f0)) {
      if (param_2 < *(int **)(param_1 + 0x1e0)) {
        if (param_2 < *(int **)(param_1 + 0x1e8)) goto LAB_140050870;
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(int **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *(undefined8 *)param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(int **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_140050870:
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400508a2. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

