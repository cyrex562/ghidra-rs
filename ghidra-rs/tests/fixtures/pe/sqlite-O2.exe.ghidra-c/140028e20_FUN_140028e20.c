
undefined8 FUN_140028e20(undefined1 *param_1)

{
  byte bVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  ushort uVar5;
  undefined1 uVar6;
  byte bVar7;
  longlong lVar8;
  code *pcVar9;
  byte bVar10;
  undefined8 uVar11;
  byte bVar12;
  longlong lVar13;
  longlong lVar14;
  
  lVar3 = *(longlong *)(param_1 + 0x48);
  lVar4 = *(longlong *)(param_1 + 0x50);
  bVar1 = param_1[9];
  bVar12 = *(byte *)(lVar4 + (ulonglong)bVar1);
  bVar7 = bVar12 >> 3;
  param_1[8] = bVar7;
  bVar10 = bVar7 * -4 + 4;
  param_1[10] = bVar10;
  *(code **)(param_1 + 0x78) = FUN_1400290f0;
  bVar12 = bVar12 & 0xf7;
  if (bVar12 == 2) {
    param_1[1] = 0;
    lVar13 = 0x2c;
    lVar14 = 0x2a;
    pcVar9 = FUN_140029560;
LAB_140028f14:
    uVar6 = 0;
  }
  else {
    if (bVar12 != 5) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x10781);
      uVar11 = 0x10817;
      goto LAB_140028fd4;
    }
    param_1[1] = 1;
    lVar13 = 0x30;
    lVar14 = 0x2e;
    if (bVar7 == 0) {
      *(code **)(param_1 + 0x78) = FUN_1400294f0;
      pcVar9 = FUN_140029520;
      goto LAB_140028f14;
    }
    pcVar9 = FUN_140029280;
    uVar6 = 1;
  }
  lVar8 = (ulonglong)bVar1 + lVar4;
  param_1[2] = uVar6;
  *(code **)(param_1 + 0x80) = pcVar9;
  *(undefined2 *)(param_1 + 0xe) = *(undefined2 *)(lVar3 + lVar14);
  *(undefined2 *)(param_1 + 0x10) = *(undefined2 *)(lVar3 + lVar13);
  param_1[0xb] = *(undefined1 *)(lVar3 + 0x25);
  iVar2 = *(int *)(lVar3 + 0x34);
  *(short *)(param_1 + 0x1a) = (short)iVar2 + -1;
  param_1[0xc] = 0;
  *(ushort *)(param_1 + 0x12) = bVar1 + 8 + (ushort)bVar10;
  *(ulonglong *)(param_1 + 0x60) = lVar8 + (ulonglong)bVar10 + 8;
  *(ulonglong *)(param_1 + 0x58) = (ulonglong)*(uint *)(lVar3 + 0x38) + lVar4;
  *(ulonglong *)(param_1 + 0x68) = lVar4 + (ulonglong)bVar10;
  uVar5 = *(ushort *)(lVar8 + 3);
  uVar5 = uVar5 << 8 | uVar5 >> 8;
  *(ushort *)(param_1 + 0x18) = uVar5;
  if ((uint)uVar5 <= (iVar2 - 8U) / 6) {
    *(undefined4 *)(param_1 + 0x14) = 0xffffffff;
    *param_1 = 1;
    if ((*(byte *)(*(longlong *)(lVar3 + 8) + 0x32) & 0x20) == 0) {
      return 0;
    }
    uVar11 = FUN_140029010((longlong)param_1);
    return uVar11;
  }
  uVar11 = 0x10825;
LAB_140028fd4:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar11);
  return 0xb;
}

