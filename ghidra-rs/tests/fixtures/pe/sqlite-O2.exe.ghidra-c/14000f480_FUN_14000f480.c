
ulonglong FUN_14000f480(longlong *param_1,uint param_2,double *param_3)

{
  double dVar1;
  undefined8 *puVar2;
  longlong *plVar3;
  uint uVar4;
  undefined8 uVar5;
  undefined4 extraout_var;
  ulonglong uVar6;
  longlong lVar7;
  longlong lVar8;
  int iVar9;
  longlong lVar10;
  
  uVar6 = (ulonglong)((byte)(&DAT_1400fd450)[*(ushort *)(param_3 + 1) & 0x3f] - 1);
  if (3 < (byte)(&DAT_1400fd450)[*(ushort *)(param_3 + 1) & 0x3f] - 1) {
    uVar6 = FUN_14000f0e0(param_1,param_2,(double)param_3,uVar6);
    return uVar6;
  }
  lVar10 = (longlong)&switchD_14000f4c8::switchdataD_1400fa578 +
           (longlong)(int)(&switchD_14000f4c8::switchdataD_1400fa578)[uVar6];
  switch(uVar6) {
  case 0:
    dVar1 = *param_3;
    uVar6 = FUN_14000f0e0(param_1,param_2,(double)param_3,lVar10);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    lVar10 = param_1[0x11];
    lVar7 = (longlong)(int)param_2 * 0x38;
    if ((*(byte *)(lVar10 + -0x2f + lVar7) & 0x24) == 0) {
      *(double *)(lVar10 + lVar7 + -0x38) = dVar1;
      *(undefined2 *)(lVar10 + lVar7 + -0x30) = 4;
    }
    else {
      FUN_140034420((longlong *)(lVar7 + lVar10 + -0x38),(longlong)dVar1);
    }
    break;
  case 1:
    dVar1 = *param_3;
    uVar6 = FUN_14000f0e0(param_1,param_2,(double)param_3,lVar10);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    lVar7 = param_1[0x11];
    lVar8 = (longlong)(int)param_2 * 0x38;
    lVar10 = lVar7 + lVar8;
    if ((*(byte *)(lVar7 + -0x2f + lVar8) & 0x24) == 0) {
      *(undefined2 *)(lVar10 + -0x30) = 1;
    }
    else {
      FUN_140032c20((longlong *)(lVar8 + lVar7 + -0x38));
    }
    if (NAN(dVar1)) {
      return 0;
    }
    *(double *)(lVar10 + -0x38) = dVar1;
    *(undefined2 *)(lVar10 + -0x30) = 8;
    return 0;
  case 2:
    uVar6 = FUN_14000eeb0(param_1,param_2,(undefined8 *)param_3[2],
                          (longlong)*(int *)((longlong)param_3 + 0xc),
                          (undefined *)0xffffffffffffffff,*(char *)((longlong)param_3 + 10));
    return uVar6;
  case 3:
    if ((*(ushort *)(param_3 + 1) & 0x4000) != 0) {
      iVar9 = *(int *)param_3;
      uVar6 = FUN_14000f0e0(param_1,param_2,(double)param_3,lVar10);
      if ((int)uVar6 != 0) {
        return uVar6;
      }
      lVar7 = param_1[0x11];
      lVar8 = (longlong)(int)param_2 * 0x38;
      lVar10 = lVar7 + lVar8;
      if (((*(byte *)(lVar7 + -0x2f + lVar8) & 0x24) != 0) || (*(int *)(lVar10 + -0x18) != 0)) {
        FUN_140032b50((longlong *)(lVar8 + lVar7 + -0x38));
      }
      *(undefined2 *)(lVar10 + -0x30) = 0x4010;
      if (iVar9 < 1) {
        iVar9 = 0;
      }
      *(undefined4 *)(lVar10 + -0x2c) = 0;
      *(int *)(lVar10 + -0x38) = iVar9;
      *(undefined1 *)(lVar10 + -0x2e) = 1;
      *(undefined8 *)(lVar10 + -0x28) = 0;
      return 0;
    }
    puVar2 = (undefined8 *)param_3[2];
    iVar9 = *(int *)((longlong)param_3 + 0xc);
    uVar6 = FUN_14000f0e0(param_1,param_2,(double)param_3,lVar10);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    if (puVar2 != (undefined8 *)0x0) {
      uVar5 = FUN_14000d980((longlong *)((longlong)(int)param_2 * 0x38 + param_1[0x11] + -0x38),
                            puVar2,(longlong)iVar9,'\0',(undefined *)0xffffffffffffffff);
      uVar4 = (uint)uVar5;
      if (uVar4 == 0) {
        return 0;
      }
      plVar3 = (longlong *)*param_1;
      *(uint *)(plVar3 + 10) = uVar4;
      FUN_140020a40(plVar3,uVar4);
      uVar4 = FUN_1400303b0((longlong *)*param_1,uVar4);
      return CONCAT44(extraout_var,uVar4);
    }
  }
  return 0;
}

