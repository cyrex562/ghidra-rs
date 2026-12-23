
int * FUN_140099fc0(longlong *param_1,int *param_2,int param_3,int param_4)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  longlong lVar8;
  int *piVar9;
  int iVar10;
  longlong lVar11;
  ulonglong uVar12;
  longlong lVar13;
  
  iVar10 = *param_2;
  if ((uint)(iVar10 + param_3) <= (uint)param_2[1]) goto LAB_14009a079;
  if (199 < iVar10 + param_3) {
    FUN_1400117e0(param_1);
    return (int *)0x0;
  }
  lVar8 = *param_1;
  lVar11 = (longlong)param_3 + (longlong)iVar10 * 2;
  lVar13 = 200;
  if (lVar11 < 200) {
    lVar13 = lVar11;
  }
  uVar12 = lVar13 * 0x70 | 8;
  if (param_2 < *(int **)(lVar8 + 0x1f0)) {
    if (param_2 < *(int **)(lVar8 + 0x1e0)) {
      if ((param_2 < *(int **)(lVar8 + 0x1e8)) || (*(ushort *)(lVar8 + 0x1a6) < uVar12))
      goto LAB_14009a05f;
    }
    else if (0x80 < uVar12) goto LAB_14009a05f;
  }
  else {
LAB_14009a05f:
    param_2 = (int *)FUN_14001d080(lVar8,(undefined8 *)param_2,uVar12);
    if (param_2 == (int *)0x0) {
      return (int *)0x0;
    }
    iVar10 = *param_2;
  }
  param_2[1] = (int)lVar13;
LAB_14009a079:
  if (iVar10 - param_4 != 0 && param_4 <= iVar10) {
    lVar13 = (longlong)iVar10;
    lVar8 = (longlong)param_3;
    lVar11 = lVar13;
    if ((iVar10 - param_4 & 1U) != 0) {
      lVar11 = lVar13 + -1;
      uVar1 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x1a + 2);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x1a) =
           *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x1a);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x1a + 2) = uVar1;
      uVar1 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x16 + 2);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x16) =
           *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x16);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x16 + 2) = uVar1;
      uVar1 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x12 + 2);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x12) =
           *(undefined8 *)(param_2 + lVar11 * 0x1c + 0x12);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0x12 + 2) = uVar1;
      uVar1 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 2);
      uVar2 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 2 + 2);
      uVar3 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 6);
      uVar4 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 6 + 2);
      uVar5 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 10);
      uVar6 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 10 + 2);
      uVar7 = *(undefined8 *)(param_2 + lVar11 * 0x1c + 0xe + 2);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0xe) =
           *(undefined8 *)(param_2 + lVar11 * 0x1c + 0xe);
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 0xe + 2) = uVar7;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 10) = uVar5;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 10 + 2) = uVar6;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 6) = uVar3;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 6 + 2) = uVar4;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 2) = uVar1;
      *(undefined8 *)(param_2 + lVar8 * 0x1c + lVar11 * 0x1c + 2 + 2) = uVar2;
    }
    if (lVar13 + -1 != (longlong)param_4) {
      piVar9 = param_2 + lVar11 * 0x1c + -0x36;
      do {
        uVar1 = *(undefined8 *)(piVar9 + 0x36);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x34) = *(undefined8 *)(piVar9 + 0x34);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x34 + 2) = uVar1;
        uVar1 = *(undefined8 *)(piVar9 + 0x32);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x30) = *(undefined8 *)(piVar9 + 0x30);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x30 + 2) = uVar1;
        uVar1 = *(undefined8 *)(piVar9 + 0x2e);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x2c) = *(undefined8 *)(piVar9 + 0x2c);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x2c + 2) = uVar1;
        uVar1 = *(undefined8 *)(piVar9 + 0x1c);
        uVar2 = *(undefined8 *)(piVar9 + 0x1e);
        uVar3 = *(undefined8 *)(piVar9 + 0x20);
        uVar4 = *(undefined8 *)(piVar9 + 0x22);
        uVar5 = *(undefined8 *)(piVar9 + 0x24);
        uVar6 = *(undefined8 *)(piVar9 + 0x26);
        uVar7 = *(undefined8 *)(piVar9 + 0x2a);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x28) = *(undefined8 *)(piVar9 + 0x28);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x28 + 2) = uVar7;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x24) = uVar5;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x24 + 2) = uVar6;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x20) = uVar3;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x20 + 2) = uVar4;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x1c) = uVar1;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x1c + 2) = uVar2;
        lVar11 = lVar11 + -2;
        uVar1 = *(undefined8 *)(piVar9 + 2);
        uVar2 = *(undefined8 *)(piVar9 + 4);
        uVar3 = *(undefined8 *)(piVar9 + 6);
        uVar4 = *(undefined8 *)(piVar9 + 8);
        uVar5 = *(undefined8 *)(piVar9 + 10);
        uVar6 = *(undefined8 *)(piVar9 + 0xc);
        uVar7 = *(undefined8 *)(piVar9 + 0xe);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c) = *(undefined8 *)piVar9;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 2) = uVar1;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 4) = uVar2;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 4 + 2) = uVar3;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 8) = uVar4;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 8 + 2) = uVar5;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0xc) = uVar6;
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0xc + 2) = uVar7;
        uVar1 = *(undefined8 *)(piVar9 + 0x12);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x10) = *(undefined8 *)(piVar9 + 0x10);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x10 + 2) = uVar1;
        uVar1 = *(undefined8 *)(piVar9 + 0x16);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x14) = *(undefined8 *)(piVar9 + 0x14);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x14 + 2) = uVar1;
        uVar1 = *(undefined8 *)(piVar9 + 0x1a);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x18) = *(undefined8 *)(piVar9 + 0x18);
        *(undefined8 *)(piVar9 + lVar8 * 0x1c + 0x18 + 2) = uVar1;
        piVar9 = piVar9 + -0x38;
      } while (param_4 < lVar11);
    }
    iVar10 = *param_2;
  }
  lVar11 = (longlong)param_4;
  *param_2 = iVar10 + param_3;
  FUN_1400d1de0((undefined1 (*) [16])(param_2 + lVar11 * 0x1c + 2),0,(longlong)param_3 * 0x70);
  if (0 < param_3) {
    piVar9 = param_2 + lVar11 * 0x1c + 0x13;
    do {
      *piVar9 = -1;
      lVar11 = lVar11 + 1;
      piVar9 = piVar9 + 0x1c;
    } while (lVar11 < param_4 + param_3);
  }
  return param_2;
}

