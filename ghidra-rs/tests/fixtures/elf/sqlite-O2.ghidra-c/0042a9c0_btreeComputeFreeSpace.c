
undefined8 btreeComputeFreeSpace(long param_1)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  uint uVar4;
  ulong uVar5;
  undefined8 uVar6;
  uint uVar7;
  uint uVar8;
  long lVar9;
  int iVar10;
  
  uVar5 = (ulong)*(byte *)(param_1 + 9);
  lVar3 = *(long *)(param_1 + 0x50);
  uVar2 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
  uVar7 = (CONCAT11(*(undefined1 *)(lVar3 + 5 + uVar5),*(undefined1 *)(lVar3 + 6 + uVar5)) - 1 &
          0xffff) + 1;
  iVar10 = *(byte *)(lVar3 + 7 + uVar5) + uVar7;
  uVar4 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 1 + uVar5),*(undefined1 *)(lVar3 + 2 + uVar5));
  if (uVar4 == 0) {
LAB_0042aaa8:
    iVar1 = *(byte *)(param_1 + 9) + 8 + (uint)*(byte *)(param_1 + 10) +
            (uint)*(ushort *)(param_1 + 0x18) * 2;
    if ((iVar10 <= (int)uVar2) && (iVar1 <= iVar10)) {
      *(uint *)(param_1 + 0x14) = iVar10 - iVar1 & 0xffff;
      return 0;
    }
    uVar6 = 0x107d3;
  }
  else if (uVar4 < uVar7) {
    uVar6 = 0x107b4;
  }
  else {
    while ((int)uVar4 <= (int)(uVar2 - 4)) {
      lVar9 = (long)(int)uVar4;
      uVar8 = (uint)CONCAT11(*(undefined1 *)(lVar3 + lVar9),*(undefined1 *)(lVar3 + 1 + lVar9));
      uVar7 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 2 + lVar9),*(undefined1 *)(lVar3 + 3 + lVar9));
      uVar4 = uVar4 + uVar7;
      iVar10 = iVar10 + uVar7;
      if (uVar8 <= uVar4 + 3) {
        if (uVar8 == 0) {
          if (uVar4 <= uVar2) goto LAB_0042aaa8;
          uVar6 = 0x107c7;
        }
        else {
          uVar6 = 0x107c3;
        }
        goto LAB_0042aa7f;
      }
      uVar4 = uVar8;
    }
    uVar6 = 0x107b9;
  }
LAB_0042aa7f:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar6,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

