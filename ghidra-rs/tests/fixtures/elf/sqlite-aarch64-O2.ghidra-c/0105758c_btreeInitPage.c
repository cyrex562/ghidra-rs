
undefined8 btreeInitPage(undefined1 *param_1)

{
  undefined4 uVar1;
  byte *pbVar2;
  int iVar3;
  uint uVar4;
  byte bVar5;
  undefined1 uVar6;
  undefined2 uVar7;
  byte bVar8;
  byte bVar9;
  undefined8 uVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  bool bVar14;
  code *pcVar15;
  long lVar16;
  
  lVar12 = *(long *)(param_1 + 0x50);
  pbVar2 = (byte *)(lVar12 + (ulong)(byte)param_1[9]);
  bVar5 = *pbVar2;
  *(code **)(param_1 + 0x78) = cellSizePtr;
  bVar9 = bVar5 >> 3;
  bVar5 = bVar5 & 0xf7;
  bVar8 = bVar9 * -4 + 4;
  lVar11 = *(long *)(param_1 + 0x48);
  param_1[8] = bVar9;
  param_1[10] = bVar8;
  if (bVar5 == 2) {
    bVar14 = false;
    pcVar15 = btreeParseCellPtrIndex;
    lVar13 = 0x2c;
    lVar16 = 0x2a;
    param_1[1] = 0;
  }
  else {
    if (bVar5 != 5) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10781,&DAT_01004379);
      uVar1 = 0x10817;
      goto LAB_01057744;
    }
    param_1[1] = 1;
    if (bVar9 == 0) {
      pcVar15 = btreeParseCellPtrNoPayload;
      *(code **)(param_1 + 0x78) = cellSizePtrNoPayload;
    }
    else {
      pcVar15 = btreeParseCellPtr;
    }
    bVar14 = bVar9 != 0;
    lVar13 = 0x30;
    lVar16 = 0x2e;
  }
  param_1[2] = bVar14;
  uVar7 = *(undefined2 *)(lVar11 + lVar16);
  iVar3 = *(int *)(lVar11 + 0x34);
  *(code **)(param_1 + 0x80) = pcVar15;
  *(undefined2 *)(param_1 + 0xe) = uVar7;
  uVar4 = *(uint *)(lVar11 + 0x38);
  uVar6 = *(undefined1 *)(lVar11 + 0x25);
  uVar7 = *(undefined2 *)(lVar11 + lVar13);
  param_1[0xc] = 0;
  *(ushort *)(param_1 + 0x12) = (ushort)(byte)param_1[9] + (ushort)bVar8 + 8;
  *(undefined2 *)(param_1 + 0x10) = uVar7;
  param_1[0xb] = uVar6;
  *(ulong *)(param_1 + 0x58) = lVar12 + (ulong)uVar4;
  *(byte **)(param_1 + 0x60) = pbVar2 + (ulong)bVar8 + 8;
  *(short *)(param_1 + 0x1a) = (short)iVar3 + -1;
  *(ulong *)(param_1 + 0x68) = lVar12 + (ulong)bVar8;
  uVar4 = (uint)(*(ushort *)(pbVar2 + 3) >> 8) | (*(ushort *)(pbVar2 + 3) & 0xff00ff) << 8;
  *(short *)(param_1 + 0x18) = (short)uVar4;
  if (uVar4 <= (iVar3 - 8U) / 6) {
    lVar11 = *(long *)(lVar11 + 8);
    *(undefined4 *)(param_1 + 0x14) = 0xffffffff;
    *param_1 = 1;
    if ((*(byte *)(lVar11 + 0x32) >> 5 & 1) == 0) {
      return 0;
    }
    uVar10 = btreeCellSizeCheck();
    return uVar10;
  }
  uVar1 = 0x10825;
LAB_01057744:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar1,&DAT_01004379);
  return 0xb;
}

