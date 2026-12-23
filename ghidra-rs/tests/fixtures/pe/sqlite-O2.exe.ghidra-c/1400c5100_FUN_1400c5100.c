
void FUN_1400c5100(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  double *pdVar2;
  longlong lVar3;
  bool bVar4;
  double dVar5;
  double *pdVar6;
  ulonglong uVar7;
  ushort uVar8;
  
  pdVar2 = (double *)*param_3;
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    pdVar6 = (double *)FUN_14000e330((longlong)param_1,0x38);
  }
  else {
    pdVar6 = *(double **)(param_1[2] + 0x10);
  }
  if (pdVar6 == (double *)0x0) {
    return;
  }
  if ((0xaaaaaaaaaaaaaaaaU >> ((ulonglong)*(uint *)(pdVar2 + 1) & 0x3f) & 1) != 0) {
    if (*(short *)(pdVar6 + 1) == 0) {
      return;
    }
LAB_1400c51a3:
    *(undefined4 *)((longlong)param_1 + 0x24) = 0xffffffff;
    *(undefined1 *)(param_1 + 5) = 1;
    return;
  }
  if (*(short *)(pdVar6 + 1) == 0) {
    pdVar6[5] = *(double *)(*param_1 + 0x28);
    dVar5 = pdVar2[1];
    *pdVar6 = *pdVar2;
    pdVar6[1] = dVar5;
    pdVar6[2] = pdVar2[2];
    uVar1 = *(ushort *)(pdVar6 + 1);
    uVar8 = uVar1 & 0xfbff;
    *(ushort *)(pdVar6 + 1) = uVar8;
    if ((uVar1 & 0x12) == 0) {
      return;
    }
    if ((*(byte *)((longlong)pdVar2 + 9) & 8) != 0) {
      return;
    }
    *(ushort *)(pdVar6 + 1) = uVar8 | 0x1000;
  }
  else {
    lVar3 = *(longlong *)(param_1[1] + 8);
    uVar7 = FUN_14003fd90(pdVar6,pdVar2,
                          *(longlong *)
                           (*(longlong *)(param_1[3] + 0x90) + -8 + (longlong)(int)param_1[4] * 0x18
                           ));
    bVar4 = -1 < (int)uVar7;
    if (lVar3 == 0) {
      bVar4 = (int)uVar7 < 1;
    }
    if (bVar4) goto LAB_1400c51a3;
    if ((*(byte *)((longlong)pdVar6 + 9) & 0x24) != 0) {
      FUN_140032c20((longlong *)pdVar6);
    }
    dVar5 = pdVar2[1];
    *pdVar6 = *pdVar2;
    pdVar6[1] = dVar5;
    pdVar6[2] = pdVar2[2];
    uVar1 = *(ushort *)(pdVar6 + 1);
    uVar8 = uVar1 & 0xfbff;
    *(ushort *)(pdVar6 + 1) = uVar8;
    if ((uVar1 & 0x12) == 0) {
      return;
    }
    if ((*(byte *)((longlong)pdVar2 + 9) & 8) != 0) {
      return;
    }
    *(ushort *)(pdVar6 + 1) = uVar8 | 0x1000;
  }
  FUN_14000d550((longlong *)pdVar6);
  return;
}

