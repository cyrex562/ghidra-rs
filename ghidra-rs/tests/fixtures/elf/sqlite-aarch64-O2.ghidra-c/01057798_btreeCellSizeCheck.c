
undefined8 btreeCellSizeCheck(long param_1)

{
  long lVar1;
  int iVar2;
  ushort uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  undefined4 uVar8;
  ulong uVar9;
  long lVar10;
  
  uVar3 = *(ushort *)(param_1 + 0x18);
  iVar7 = -5;
  if (*(char *)(param_1 + 8) != '\0') {
    iVar7 = -4;
  }
  if (uVar3 != 0) {
    lVar1 = *(long *)(param_1 + 0x50);
    uVar4 = *(ushort *)(param_1 + 0x12);
    uVar9 = 0;
    uVar8 = 0x107f2;
    iVar2 = *(int *)(*(long *)(param_1 + 0x48) + 0x38);
    lVar10 = (ulong)uVar4 + lVar1 + 1;
    do {
      uVar5 = (uint)(*(ushort *)(lVar10 + -1) >> 8) | (*(ushort *)(lVar10 + -1) & 0xff00ff) << 8;
      if (uVar5 < (uint)uVar4 + (uint)uVar3 * 2 || iVar7 + iVar2 < (int)uVar5) {
LAB_01057848:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar8,&DAT_01004379);
        return 0xb;
      }
      uVar6 = (**(code **)(param_1 + 0x78))(param_1,lVar1 + (ulong)uVar5);
      if (iVar2 < (int)(uVar5 + (uVar6 & 0xffff))) {
        uVar8 = 0x107f7;
        goto LAB_01057848;
      }
      uVar9 = uVar9 + 1;
      lVar10 = lVar10 + 2;
    } while (uVar9 < *(ushort *)(param_1 + 0x18));
  }
  return 0;
}

