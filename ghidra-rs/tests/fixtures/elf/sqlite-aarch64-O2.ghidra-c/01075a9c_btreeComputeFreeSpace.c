
undefined8 btreeComputeFreeSpace(long param_1)

{
  ushort *puVar1;
  int iVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  undefined8 uVar10;
  int iVar11;
  uint uVar12;
  
  lVar3 = *(long *)(param_1 + 0x50) + (ulong)*(byte *)(param_1 + 9);
  uVar12 = (uint)(*(ushort *)(lVar3 + 1) >> 8) | (*(ushort *)(lVar3 + 1) & 0xff00ff) << 8;
  uVar4 = CONCAT11(*(undefined1 *)(lVar3 + 5),*(undefined1 *)(lVar3 + 6)) - 1 & 0xffff;
  uVar5 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
  iVar11 = uVar4 + *(byte *)(lVar3 + 7) + 1;
  if (uVar12 != 0) {
    if (uVar12 <= uVar4) {
      uVar10 = 0x107b4;
      goto LAB_01075c1c;
    }
    do {
      if ((int)(uVar5 - 4) < (int)uVar12) {
        uVar10 = 0x107b9;
        goto LAB_01075c1c;
      }
      puVar1 = (ushort *)(*(long *)(param_1 + 0x50) + (ulong)uVar12);
      uVar6 = puVar1[1];
      uVar7 = *puVar1;
      uVar8 = (uint)(uVar6 >> 8) | (uVar6 & 0xff00ff) << 8;
      uVar9 = (uint)(uVar7 >> 8) | (uVar7 & 0xff00ff) << 8;
      uVar4 = uVar8 + uVar12;
      iVar11 = uVar8 + iVar11;
      uVar12 = uVar9;
    } while (uVar4 + 3 < uVar9);
    if (uVar9 != 0) {
      uVar10 = 0x107c3;
      goto LAB_01075c1c;
    }
    if (uVar5 < uVar4) {
      uVar10 = 0x107c7;
      goto LAB_01075c1c;
    }
  }
  iVar2 = (uint)*(byte *)(param_1 + 9) + (uint)*(byte *)(param_1 + 10) +
          (uint)*(ushort *)(param_1 + 0x18) * 2 + 8;
  if (iVar11 <= (int)uVar5 && iVar2 <= iVar11) {
    *(uint *)(param_1 + 0x14) = iVar11 - iVar2 & 0xffff;
    return 0;
  }
  uVar10 = 0x107d3;
LAB_01075c1c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,&DAT_01004379);
  return 0xb;
}

