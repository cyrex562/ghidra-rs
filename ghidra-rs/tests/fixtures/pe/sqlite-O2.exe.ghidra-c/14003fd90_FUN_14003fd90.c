
ulonglong FUN_14003fd90(double *param_1,double *param_2,longlong param_3)

{
  ushort uVar1;
  ushort uVar2;
  double dVar3;
  double dVar4;
  longlong lVar5;
  ushort uVar6;
  int iVar7;
  undefined4 extraout_var;
  ulonglong uVar8;
  uint uVar9;
  bool bVar10;
  bool bVar11;
  
  uVar1 = *(ushort *)(param_1 + 1);
  uVar2 = *(ushort *)(param_2 + 1);
  uVar6 = uVar2 | uVar1;
  if ((uVar6 & 1) != 0) {
    return (ulonglong)((uVar2 & 1) - (uVar1 & 1));
  }
  if ((uVar6 & 0x2c) == 0) {
    if ((uVar6 & 2) != 0) {
      if ((uVar1 & 2) == 0) {
        return 1;
      }
      if ((uVar2 & 2) == 0) {
        return 0xffffffff;
      }
      if (param_3 != 0) {
        uVar8 = FUN_140045b60((ulonglong *)param_1,(ulonglong *)param_2,param_3,(undefined1 *)0x0);
        return uVar8;
      }
    }
    iVar7 = FUN_140045ce0((uint *)param_1,(int *)param_2);
    return CONCAT44(extraout_var,iVar7);
  }
  if ((uVar2 & uVar1 & 0x24) == 0) {
    if ((uVar2 & uVar1 & 8) != 0) {
      if (*param_1 < *param_2) {
        return 0xffffffff;
      }
      return (ulonglong)(*param_2 < *param_1);
    }
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 & 8) == 0) {
        return 1;
      }
      if ((uVar2 & 0x24) == 0) {
        return 0xffffffff;
      }
      dVar4 = (double)(longlong)*param_2;
      dVar3 = *param_1;
      uVar9 = -(uint)(dVar3 < dVar4);
      bVar10 = dVar3 == dVar4;
      bVar11 = dVar3 < dVar4;
      uVar8 = 1;
    }
    else {
      if ((uVar2 & 8) == 0) {
        if ((uVar2 & 0x24) == 0) {
          return 0xffffffff;
        }
        dVar3 = *param_2;
        dVar4 = *param_1;
        bVar11 = SBORROW8((longlong)dVar4,(longlong)dVar3);
        lVar5 = (longlong)dVar4 - (longlong)dVar3;
        bVar10 = dVar4 == dVar3;
        if ((longlong)dVar4 < (longlong)dVar3) {
          return 0xffffffff;
        }
        goto LAB_14003fdc9;
      }
      dVar4 = (double)(longlong)*param_1;
      dVar3 = *param_2;
      uVar9 = (uint)(dVar3 < dVar4);
      bVar10 = dVar3 == dVar4;
      bVar11 = dVar3 < dVar4;
      uVar8 = 0xffffffff;
    }
    if (bVar11 || bVar10) {
      uVar8 = (ulonglong)uVar9;
    }
  }
  else {
    dVar3 = *param_2;
    dVar4 = *param_1;
    bVar11 = SBORROW8((longlong)dVar4,(longlong)dVar3);
    lVar5 = (longlong)dVar4 - (longlong)dVar3;
    bVar10 = dVar4 == dVar3;
    if ((longlong)dVar4 < (longlong)dVar3) {
      return 0xffffffff;
    }
LAB_14003fdc9:
    uVar8 = (ulonglong)(!bVar10 && bVar11 == lVar5 < 0);
  }
  return uVar8;
}

