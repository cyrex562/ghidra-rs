
void FUN_140050200(longlong param_1,undefined8 *param_2,int param_3)

{
  undefined8 *puVar1;
  int *piVar2;
  ulonglong *puVar3;
  longlong *plVar4;
  longlong lVar5;
  int iVar6;
  longlong lVar7;
  ulonglong *puVar8;
  bool bVar9;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  bVar9 = param_3 == 0;
LAB_14005024c:
  puVar1 = (undefined8 *)param_2[10];
  if ((int *)param_2[4] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[4]);
  }
  FUN_1400504b0(param_1,(int *)param_2[5]);
  if ((char *)param_2[6] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[6]);
  }
  if ((int *)param_2[7] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[7]);
  }
  if ((char *)param_2[8] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[8]);
  }
  if ((int *)param_2[9] != (int *)0x0) {
    FUN_140055d40(param_1,(int *)param_2[9]);
  }
  if ((char *)param_2[0xc] != (char *)0x0) {
    FUN_14004fd70(param_1,(char *)param_2[0xc]);
  }
  piVar2 = (int *)param_2[0xd];
  if (piVar2 == (int *)0x0) goto LAB_14005036c;
  if (0 < *piVar2) {
    puVar8 = (ulonglong *)(piVar2 + 4);
    lVar7 = 0;
    do {
      FUN_140050c20(param_1,puVar8);
      lVar7 = lVar7 + 1;
      puVar8 = puVar8 + 6;
    } while (lVar7 < *piVar2);
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)piVar2);
      goto LAB_14005036c;
    }
    if (piVar2 < *(int **)(param_1 + 0x1f0)) {
      if (*(int **)(param_1 + 0x1e0) <= piVar2) {
        *(undefined8 *)piVar2 = *(undefined8 *)(param_1 + 0x1d8);
        *(int **)(param_1 + 0x1d8) = piVar2;
        goto LAB_14005036c;
      }
      if (*(int **)(param_1 + 0x1e8) <= piVar2) {
        *(undefined8 *)piVar2 = *(undefined8 *)(param_1 + 0x1c8);
        *(int **)(param_1 + 0x1c8) = piVar2;
        goto LAB_14005036c;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(piVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(piVar2);
LAB_14005036c:
  puVar8 = (ulonglong *)param_2[0xf];
  while (puVar8 != (ulonglong *)0x0) {
    puVar3 = (ulonglong *)puVar8[8];
    FUN_14004ff90(param_1,puVar8);
    puVar8 = puVar3;
  }
  do {
    lVar7 = param_2[0xe];
    do {
      if (lVar7 == 0) {
        if (!bVar9) {
          if (param_1 == 0) {
LAB_140050410:
            if (DAT_14011ca28 != 0) {
              iVar6 = (*DAT_14011ca60)(param_2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(param_2);
          }
          else if (*(longlong *)(param_1 + 0x300) == 0) {
            if (*(undefined8 **)(param_1 + 0x1f0) <= param_2) goto LAB_140050410;
            if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
              if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140050410;
              *param_2 = *(undefined8 *)(param_1 + 0x1c8);
              *(undefined8 **)(param_1 + 0x1c8) = param_2;
            }
            else {
              *param_2 = *(undefined8 *)(param_1 + 0x1d8);
              *(undefined8 **)(param_1 + 0x1d8) = param_2;
            }
          }
          else {
            FUN_14001cf80(param_1,(ulonglong)param_2);
          }
        }
        bVar9 = false;
        param_2 = puVar1;
        if (puVar1 == (undefined8 *)0x0) {
          return;
        }
        goto LAB_14005024c;
      }
      plVar4 = *(longlong **)(lVar7 + 0x38);
    } while (plVar4 == (longlong *)0x0);
    lVar5 = *(longlong *)(lVar7 + 0x40);
    *plVar4 = lVar5;
    if (lVar5 != 0) {
      *(longlong **)(lVar5 + 0x38) = plVar4;
    }
    *(undefined8 *)(lVar7 + 0x38) = 0;
  } while( true );
}

