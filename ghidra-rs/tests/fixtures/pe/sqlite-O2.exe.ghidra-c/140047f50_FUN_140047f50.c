
undefined4 FUN_140047f50(longlong param_1)

{
  ushort uVar1;
  uint uVar2;
  longlong lVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  uint uVar7;
  ushort uVar8;
  int iVar9;
  undefined8 uVar10;
  uint uVar11;
  
  lVar3 = *(longlong *)(param_1 + 0x50);
  uVar2 = *(uint *)(*(longlong *)(param_1 + 0x48) + 0x38);
  uVar5 = (ulonglong)*(byte *)(param_1 + 9);
  uVar7 = CONCAT11(*(undefined1 *)(lVar3 + 5 + uVar5),*(undefined1 *)(lVar3 + 6 + uVar5)) - 1 &
          0xffff;
  uVar8 = *(ushort *)(lVar3 + 1 + uVar5);
  uVar8 = uVar8 << 8 | uVar8 >> 8;
  iVar9 = *(byte *)(lVar3 + 7 + uVar5) + uVar7 + 1;
  if (uVar8 != 0) {
    if (uVar8 <= uVar7) {
      uVar10 = 0x107b4;
      goto LAB_140048108;
    }
    uVar7 = (uint)uVar8;
    do {
      uVar6 = uVar7;
      if ((int)(uVar2 - 4) < (int)uVar6) {
        uVar10 = 0x107b9;
        goto LAB_140048108;
      }
      uVar8 = *(ushort *)(lVar3 + (ulonglong)uVar6);
      uVar1 = *(ushort *)(lVar3 + 2 + (ulonglong)uVar6);
      uVar7 = (uint)(ushort)(uVar8 << 8 | uVar8 >> 8);
      uVar11 = (uint)(ushort)(uVar1 << 8 | uVar1 >> 8);
      iVar9 = iVar9 + uVar11;
    } while (uVar11 + uVar6 + 3 < uVar7);
    if (uVar7 != 0) {
      uVar10 = 0x107c3;
      goto LAB_140048108;
    }
    if (uVar2 < uVar11 + uVar6) {
      uVar10 = 0x107c7;
      goto LAB_140048108;
    }
  }
  if ((iVar9 <= (int)uVar2) &&
     (iVar4 = (uint)*(byte *)(param_1 + 9) + (uint)*(byte *)(param_1 + 10) +
              (uint)*(ushort *)(param_1 + 0x18) * 2 + 8, iVar4 <= iVar9)) {
    *(uint *)(param_1 + 0x14) = iVar9 - iVar4 & 0xffff;
    return 0;
  }
  uVar10 = 0x107d3;
LAB_140048108:
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar10);
  return 0xb;
}

