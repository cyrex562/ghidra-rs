
void FUN_1400cca10(undefined8 *param_1,undefined8 param_2,longlong *param_3,undefined8 param_4)

{
  ushort uVar1;
  double *pdVar2;
  longlong *plVar3;
  longlong lVar4;
  undefined1 uVar5;
  int iVar6;
  double *pdVar7;
  undefined7 extraout_var;
  double dVar8;
  undefined8 uVar9;
  longlong *plVar10;
  double dVar11;
  undefined1 uVar12;
  undefined7 uVar13;
  
  uVar12 = (undefined1)param_4;
  uVar13 = (undefined7)((ulonglong)param_4 >> 8);
  plVar10 = param_3;
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    param_2 = 0x10;
    pdVar7 = (double *)FUN_14000e330((longlong)param_1,0x10);
  }
  else {
    pdVar7 = *(double **)(param_1[2] + 0x10);
  }
  if (pdVar7 == (double *)0x0) {
    return;
  }
  uVar5 = FUN_1400101f0((double *)param_3[1]);
  iVar6 = (int)CONCAT71(extraout_var,uVar5);
  if (iVar6 == 2) {
    pdVar2 = (double *)param_3[1];
    dVar11 = pdVar2[1];
    if (((ulonglong)dVar11 & 8) == 0) {
      if (((ulonglong)dVar11 & 0x24) == 0) {
        if (((ulonglong)dVar11 & 0x12) == 0) {
          dVar11 = 0.0;
        }
        else {
          dVar11 = FUN_140033c00((longlong)pdVar2);
        }
      }
      else {
        dVar11 = (double)(longlong)*pdVar2;
      }
    }
    else {
      dVar11 = *pdVar2;
    }
    dVar8 = (double)(longlong)dVar11;
    if ((dVar11 != (double)(longlong)dVar8) || (NAN(dVar11) || NAN((double)(longlong)dVar8)))
    goto LAB_1400ccb14;
  }
  else {
    if (iVar6 != 1) goto LAB_1400ccb14;
    pdVar2 = (double *)param_3[1];
    dVar11 = pdVar2[1];
    if (((ulonglong)dVar11 & 0x24) == 0) {
      if (((ulonglong)dVar11 & 8) == 0) {
        if ((((ulonglong)dVar11 & 0x12) == 0) || (pdVar2[2] == 0.0)) goto LAB_1400ccb14;
        dVar8 = (double)FUN_140034180((longlong)pdVar2);
      }
      else {
        dVar8 = (double)FUN_140034140(*pdVar2);
      }
    }
    else {
      dVar8 = *pdVar2;
    }
  }
  if ((longlong)dVar8 < 1) {
LAB_1400ccb14:
    *(undefined4 *)((longlong)param_1 + 0x24) = 1;
    FUN_14000d980((longlong *)*param_1,
                  (undefined8 *)"second argument to nth_value must be a positive integer",-1,'\x01',
                  (undefined *)0xffffffffffffffff);
    return;
  }
  dVar11 = (double)((longlong)*pdVar7 + 1);
  *pdVar7 = dVar11;
  if (dVar8 != dVar11) {
    return;
  }
  plVar3 = (longlong *)*param_3;
  if (((plVar3 != (longlong *)0x0) &&
      (uVar9 = FUN_1400020d0(dVar11,param_2,plVar10,CONCAT71(uVar13,uVar12)), (int)uVar9 == 0)) &&
     (plVar10 = (longlong *)FUN_140002c10(0x38), plVar10 != (longlong *)0x0)) {
    plVar10[4] = 0;
    plVar10[5] = 0;
    plVar10[2] = 0;
    plVar10[3] = 0;
    *plVar10 = 0;
    plVar10[1] = 0;
    plVar10[6] = 0;
    lVar4 = plVar3[1];
    *plVar10 = *plVar3;
    plVar10[1] = lVar4;
    plVar10[2] = plVar3[2];
    uVar1 = *(ushort *)(plVar10 + 1);
    *(ushort *)(plVar10 + 1) = uVar1 & 0xfbff;
    plVar10[5] = 0;
    if ((uVar1 & 0x12) != 0) {
      *(ushort *)(plVar10 + 1) = uVar1 & 0xe3ff | 0x1000;
      uVar9 = FUN_14000d550(plVar10);
      if ((int)uVar9 != 0) {
        FUN_14000d600(plVar10);
        goto LAB_1400ccaf9;
      }
    }
    pdVar7[1] = (double)plVar10;
    return;
  }
LAB_1400ccaf9:
  pdVar7[1] = 0.0;
  plVar10 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar10 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar10 + 1) = 1;
  }
  else {
    FUN_140032c20(plVar10);
    plVar10 = (longlong *)*param_1;
  }
  *(undefined4 *)((longlong)param_1 + 0x24) = 7;
  lVar4 = plVar10[5];
  if (*(char *)(lVar4 + 99) != '\0') {
    return;
  }
  if (*(char *)(lVar4 + 100) != '\0') {
    return;
  }
  *(undefined1 *)(lVar4 + 99) = 1;
  if (0 < *(int *)(lVar4 + 0xe4)) {
    *(undefined4 *)(lVar4 + 0x198) = 1;
  }
  *(int *)(lVar4 + 0x1a0) = *(int *)(lVar4 + 0x1a0) + 1;
  *(undefined2 *)(lVar4 + 0x1a4) = 0;
  if (*(longlong *)(lVar4 + 0x160) == 0) {
    return;
  }
  *(undefined4 *)(*(longlong *)(lVar4 + 0x160) + 0x18) = 7;
  return;
}

