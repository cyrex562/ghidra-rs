
int newDatabase(long param_1)

{
  uint uVar1;
  undefined1 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  uint uVar5;
  byte bVar6;
  undefined1 uVar7;
  char cVar8;
  undefined2 uVar9;
  short sVar10;
  ushort uVar11;
  int iVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  char *pcVar16;
  undefined1 *puVar17;
  
  if (*(int *)(param_1 + 0x40) != 0) {
    return 0;
  }
  puVar17 = *(undefined1 **)(param_1 + 0x18);
  lVar13 = *(long *)(puVar17 + 0x70);
  pcVar16 = *(char **)(puVar17 + 0x50);
  lVar14 = *(long *)(lVar13 + 0x28);
  if (((*(ushort *)(lVar13 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar14 + 0x20) < *(uint *)(lVar13 + 0x30))) {
    if (*(int *)(lVar14 + 0x30) != 0) {
      return *(int *)(lVar14 + 0x30);
    }
    if (*(uint *)(lVar14 + 0xc0) < *(uint *)(lVar14 + 0xb8)) {
      iVar12 = pagerWriteLargeSector();
    }
    else {
      iVar12 = pager_write(lVar13);
    }
  }
  else {
    if (*(int *)(lVar14 + 0x80) == 0) goto LAB_010592dc;
    iVar12 = subjournalPageIfRequired(lVar13);
  }
  if (iVar12 != 0) {
    return iVar12;
  }
LAB_010592dc:
  pcVar16[8] = 'o';
  pcVar16[9] = 'r';
  pcVar16[10] = 'm';
  pcVar16[0xb] = 'a';
  pcVar16[0xc] = 't';
  pcVar16[0xd] = ' ';
  pcVar16[0xe] = '3';
  pcVar16[0xf] = '\0';
  pcVar16[0] = 'S';
  pcVar16[1] = 'Q';
  pcVar16[2] = 'L';
  pcVar16[3] = 'i';
  pcVar16[4] = 't';
  pcVar16[5] = 'e';
  pcVar16[6] = ' ';
  pcVar16[7] = 'f';
  pcVar16[0x10] = (char)((uint)*(undefined4 *)(param_1 + 0x34) >> 8);
  uVar9 = *(undefined2 *)(param_1 + 0x36);
  pcVar16[0x12] = '\x01';
  pcVar16[0x13] = '\x01';
  pcVar16[0x11] = (char)uVar9;
  uVar3 = *(undefined4 *)(param_1 + 0x34);
  uVar4 = *(undefined4 *)(param_1 + 0x38);
  pcVar16[0x15] = '@';
  pcVar16[0x16] = ' ';
  pcVar16[0x17] = ' ';
  pcVar16[0x20] = '\0';
  pcVar16[0x21] = '\0';
  pcVar16[0x22] = '\0';
  pcVar16[0x23] = '\0';
  pcVar16[0x24] = '\0';
  pcVar16[0x25] = '\0';
  pcVar16[0x26] = '\0';
  pcVar16[0x27] = '\0';
  pcVar16[0x18] = '\0';
  pcVar16[0x19] = '\0';
  pcVar16[0x1a] = '\0';
  pcVar16[0x1b] = '\0';
  pcVar16[0x1c] = '\0';
  pcVar16[0x1d] = '\0';
  pcVar16[0x1e] = '\0';
  pcVar16[0x1f] = '\0';
  pcVar16[0x30] = '\0';
  pcVar16[0x31] = '\0';
  pcVar16[0x32] = '\0';
  pcVar16[0x33] = '\0';
  pcVar16[0x34] = '\0';
  pcVar16[0x35] = '\0';
  pcVar16[0x36] = '\0';
  pcVar16[0x37] = '\0';
  pcVar16[0x28] = '\0';
  pcVar16[0x29] = '\0';
  pcVar16[0x2a] = '\0';
  pcVar16[0x2b] = '\0';
  pcVar16[0x2c] = '\0';
  pcVar16[0x2d] = '\0';
  pcVar16[0x2e] = '\0';
  pcVar16[0x2f] = '\0';
  pcVar16[0x40] = '\0';
  pcVar16[0x41] = '\0';
  pcVar16[0x42] = '\0';
  pcVar16[0x43] = '\0';
  pcVar16[0x44] = '\0';
  pcVar16[0x45] = '\0';
  pcVar16[0x46] = '\0';
  pcVar16[0x47] = '\0';
  pcVar16[0x38] = '\0';
  pcVar16[0x39] = '\0';
  pcVar16[0x3a] = '\0';
  pcVar16[0x3b] = '\0';
  pcVar16[0x3c] = '\0';
  pcVar16[0x3d] = '\0';
  pcVar16[0x3e] = '\0';
  pcVar16[0x3f] = '\0';
  pcVar16[0x50] = '\0';
  pcVar16[0x51] = '\0';
  pcVar16[0x52] = '\0';
  pcVar16[0x53] = '\0';
  pcVar16[0x54] = '\0';
  pcVar16[0x55] = '\0';
  pcVar16[0x56] = '\0';
  pcVar16[0x57] = '\0';
  pcVar16[0x48] = '\0';
  pcVar16[0x49] = '\0';
  pcVar16[0x4a] = '\0';
  pcVar16[0x4b] = '\0';
  pcVar16[0x4c] = '\0';
  pcVar16[0x4d] = '\0';
  pcVar16[0x4e] = '\0';
  pcVar16[0x4f] = '\0';
  pcVar16[0x14] = (char)uVar3 - (char)uVar4;
  pcVar16[0x5c] = '\0';
  pcVar16[0x5d] = '\0';
  pcVar16[0x5e] = '\0';
  pcVar16[0x5f] = '\0';
  pcVar16[0x60] = '\0';
  pcVar16[0x61] = '\0';
  pcVar16[0x62] = '\0';
  pcVar16[99] = '\0';
  pcVar16[0x54] = '\0';
  pcVar16[0x55] = '\0';
  pcVar16[0x56] = '\0';
  pcVar16[0x57] = '\0';
  pcVar16[0x58] = '\0';
  pcVar16[0x59] = '\0';
  pcVar16[0x5a] = '\0';
  pcVar16[0x5b] = '\0';
  lVar13 = *(long *)(puVar17 + 0x48);
  lVar14 = *(long *)(puVar17 + 0x50);
  bVar6 = puVar17[9];
  if ((*(ushort *)(lVar13 + 0x28) & 0xc) != 0) {
    fastMemset((____u8)(lVar14 + (ulong)bVar6),0,(ulong)(*(int *)(lVar13 + 0x38) - (uint)bVar6));
  }
  puVar2 = (undefined1 *)(lVar14 + (ulong)bVar6);
  *puVar2 = 0xd;
  *(undefined4 *)(puVar2 + 1) = 0;
  puVar2[7] = 0;
  puVar2[5] = (char)((uint)*(undefined4 *)(lVar13 + 0x38) >> 8);
  puVar2[6] = (char)*(undefined4 *)(lVar13 + 0x38);
  lVar15 = *(long *)(puVar17 + 0x48);
  *(code **)(puVar17 + 0x78) = cellSizePtr;
  *(code **)(puVar17 + 0x80) = btreeParseCellPtr;
  uVar5 = *(uint *)(lVar13 + 0x38);
  uVar1 = bVar6 + 8;
  *(undefined2 *)(puVar17 + 1) = 0x101;
  puVar17[8] = 1;
  *(ulong *)(puVar17 + 0x58) = lVar14 + (ulong)uVar5;
  uVar9 = *(undefined2 *)(lVar15 + 0x2e);
  *(uint *)(puVar17 + 0x14) = uVar5 - uVar1 & 0xffff;
  uVar7 = *(undefined1 *)(lVar15 + 0x25);
  *(undefined2 *)(puVar17 + 0xe) = uVar9;
  sVar10 = *(short *)(lVar13 + 0x34);
  puVar17[0xb] = uVar7;
  uVar9 = *(undefined2 *)(lVar15 + 0x30);
  puVar17[10] = 0;
  *(undefined2 *)(puVar17 + 0x10) = uVar9;
  *(short *)(puVar17 + 0x1a) = sVar10 + -1;
  uVar11 = *(ushort *)(param_1 + 0x28);
  *(ulong *)(puVar17 + 0x60) = lVar14 + (ulong)uVar1;
  *(long *)(puVar17 + 0x68) = lVar14;
  *(short *)(puVar17 + 0x12) = (short)uVar1;
  *(ushort *)(param_1 + 0x28) = uVar11 | 2;
  cVar8 = *(char *)(param_1 + 0x21);
  puVar17[0xc] = 0;
  *(undefined2 *)(puVar17 + 0x18) = 0;
  *puVar17 = 1;
  pcVar16[0x34] = '\0';
  pcVar16[0x35] = '\0';
  pcVar16[0x36] = '\0';
  pcVar16[0x37] = cVar8;
  cVar8 = *(char *)(param_1 + 0x22);
  pcVar16[0x40] = '\0';
  pcVar16[0x41] = '\0';
  pcVar16[0x42] = '\0';
  pcVar16[0x43] = cVar8;
  *(undefined4 *)(param_1 + 0x40) = 1;
  pcVar16[0x1f] = '\x01';
  return 0;
}

