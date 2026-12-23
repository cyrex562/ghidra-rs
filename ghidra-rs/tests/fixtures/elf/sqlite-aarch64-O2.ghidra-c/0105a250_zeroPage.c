
void zeroPage(undefined1 *param_1,uint param_2)

{
  uint uVar1;
  undefined1 *puVar2;
  long lVar3;
  long lVar4;
  undefined1 uVar5;
  short sVar6;
  undefined2 uVar7;
  uint uVar8;
  byte bVar9;
  uint uVar10;
  int iVar11;
  long lVar12;
  bool bVar13;
  code *pcVar14;
  long lVar15;
  long lVar16;
  
  lVar3 = *(long *)(param_1 + 0x48);
  lVar4 = *(long *)(param_1 + 0x50);
  bVar9 = param_1[9];
  if ((*(ushort *)(lVar3 + 0x28) & 0xc) != 0) {
    fastMemset((____u8)(lVar4 + (ulong)bVar9),0,(ulong)(*(int *)(lVar3 + 0x38) - (uint)bVar9));
  }
  puVar2 = (undefined1 *)(lVar4 + (ulong)bVar9);
  *puVar2 = (char)param_2;
  uVar8 = param_2 >> 3;
  *(undefined4 *)(puVar2 + 1) = 0;
  iVar11 = 0xc;
  if ((param_2 & 8) != 0) {
    iVar11 = 8;
  }
  puVar2[7] = 0;
  uVar1 = iVar11 + (uint)bVar9;
  puVar2[5] = (char)((uint)*(undefined4 *)(lVar3 + 0x38) >> 8);
  puVar2[6] = (char)*(undefined4 *)(lVar3 + 0x38);
  uVar10 = *(uint *)(lVar3 + 0x38);
  bVar9 = (char)uVar8 * -4 + 4;
  lVar12 = *(long *)(param_1 + 0x48);
  param_1[8] = (char)uVar8;
  param_1[10] = bVar9;
  *(uint *)(param_1 + 0x14) = uVar10 - uVar1 & 0xffff;
  *(code **)(param_1 + 0x78) = cellSizePtr;
  if ((param_2 & 0xf7) == 2) {
    bVar13 = false;
    pcVar14 = btreeParseCellPtrIndex;
    lVar15 = 0x2c;
    lVar16 = 0x2a;
    param_1[1] = 0;
  }
  else {
    if ((param_2 & 0xf7) != 5) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10781,&DAT_01004379);
      uVar10 = *(uint *)(lVar3 + 0x38);
      bVar9 = param_1[10];
      goto LAB_0105a3c0;
    }
    param_1[1] = 1;
    if (uVar8 == 0) {
      pcVar14 = btreeParseCellPtrNoPayload;
      *(code **)(param_1 + 0x78) = cellSizePtrNoPayload;
    }
    else {
      pcVar14 = btreeParseCellPtr;
    }
    bVar13 = uVar8 != 0;
    lVar15 = 0x30;
    lVar16 = 0x2e;
  }
  uVar7 = *(undefined2 *)(lVar12 + lVar16);
  param_1[2] = bVar13;
  *(code **)(param_1 + 0x80) = pcVar14;
  *(undefined2 *)(param_1 + 0xe) = uVar7;
  uVar5 = *(undefined1 *)(lVar12 + 0x25);
  *(undefined2 *)(param_1 + 0x10) = *(undefined2 *)(lVar12 + lVar15);
  param_1[0xb] = uVar5;
LAB_0105a3c0:
  *(short *)(param_1 + 0x12) = (short)uVar1;
  *(ulong *)(param_1 + 0x58) = lVar4 + (ulong)uVar10;
  sVar6 = *(short *)(lVar3 + 0x34);
  *(ulong *)(param_1 + 0x60) = lVar4 + (ulong)uVar1;
  *(ulong *)(param_1 + 0x68) = lVar4 + (ulong)bVar9;
  param_1[0xc] = 0;
  *(short *)(param_1 + 0x1a) = sVar6 + -1;
  *(undefined2 *)(param_1 + 0x18) = 0;
  *param_1 = 1;
  return;
}

