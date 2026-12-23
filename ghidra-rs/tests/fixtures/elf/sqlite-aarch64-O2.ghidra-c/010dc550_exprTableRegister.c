
undefined8 * exprTableRegister(long *param_1,long param_2,int param_3,uint param_4)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ____u8 dest;
  ulong uVar7;
  undefined8 *puVar8;
  usize uVar9;
  undefined8 *puVar10;
  ushort uVar11;
  long lVar12;
  long lVar13;
  ulong uVar14;
  ushort *puVar15;
  long lVar16;
  long lVar17;
  ulong uVar18;
  ushort *puVar19;
  long lVar20;
  c_char *pcVar21;
  ulong uVar22;
  uint uVar23;
  short sVar24;
  short sVar26;
  short sVar27;
  undefined8 uVar25;
  short sVar28;
  short sVar29;
  short sVar31;
  short sVar32;
  undefined8 uVar30;
  short sVar33;
  short sVar34;
  uint5 uVar35;
  short sVar37;
  short sVar38;
  ushort uVar39;
  undefined8 uVar36;
  short sVar40;
  short sVar41;
  short sVar43;
  short sVar44;
  undefined8 uVar42;
  short sVar45;
  
  uVar11 = (ushort)param_4;
  lVar20 = *param_1;
  uVar22 = (ulong)param_4;
  puVar8 = (undefined8 *)sqlite3DbMallocRawNN(lVar20,0x49);
  if (puVar8 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  uVar25 = 0;
  uVar30 = 0;
  puVar8[8] = 0;
  puVar8[1] = 0;
  *puVar8 = 0;
  puVar8[3] = 0;
  puVar8[2] = 0;
  *(undefined1 *)puVar8 = 0xaf;
  puVar8[5] = 0;
  puVar8[4] = 0;
  puVar8[7] = 0;
  puVar8[6] = 0;
  *(undefined2 *)((long)puVar8 + 0x32) = 0xffff;
  *(undefined1 *)(puVar8 + 9) = 0;
  puVar8[1] = puVar8 + 9;
  *(undefined4 *)(puVar8 + 5) = 1;
  if (((param_4 >> 0xf & 1) != 0) || ((uint)*(ushort *)(param_2 + 0x34) == (param_4 & 0xffff))) {
    *(int *)((long)puVar8 + 0x2c) = param_3;
    *(undefined1 *)((long)puVar8 + 1) = 0x44;
    return puVar8;
  }
  lVar12 = *(long *)(param_2 + 8);
  puVar10 = (undefined8 *)(lVar12 + (ulong)uVar11 * 0x10);
  if ((*(byte *)(param_2 + 0x30) >> 5 & 1) == 0) {
    uVar23 = (uint)*(ushort *)((long)puVar10 + 0xe);
    uVar39 = uVar11;
    goto LAB_010dc7b0;
  }
  if ((param_4 & 0xffff) == 0) {
    uVar39 = 0;
  }
  else {
    uVar14 = uVar22 & 0xffff;
    if ((param_4 & 0xffff) < 5) {
      lVar16 = 0;
      uVar39 = 0;
    }
    else {
      if ((param_4 & 0xffff) < 0x11) {
        lVar16 = 0;
        uVar39 = 0;
      }
      else {
        uVar36 = 0;
        uVar42 = 0;
        puVar15 = (ushort *)(lVar12 + 0x8e);
        uVar18 = uVar22 & 0xffff;
        uVar7 = 0x10;
        if ((param_4 & 0xf) != 0) {
          uVar7 = uVar22 & 0xf;
        }
        lVar16 = uVar14 - uVar7;
        do {
          uVar18 = uVar18 - 0x10;
          uVar39 = *puVar15;
          puVar2 = puVar15 + 8;
          puVar19 = puVar15 + 0x10;
          puVar3 = puVar15 + 0x18;
          puVar1 = puVar15 + 0x20;
          puVar4 = puVar15 + 0x28;
          puVar5 = puVar15 + 0x30;
          puVar6 = puVar15 + 0x38;
          sVar24 = (ushort)(~(byte)(puVar15[-0x40] >> 5) & 1) + (short)uVar25;
          sVar26 = (ushort)(~((byte)puVar15[-0x38] >> 5) & 1) + (short)((ulong)uVar25 >> 0x10);
          sVar27 = (ushort)(~((byte)puVar15[-0x30] >> 5) & 1) + (short)((ulong)uVar25 >> 0x20);
          sVar28 = (ushort)(~(byte)(puVar15[-0x28] >> 5) & 1) + (short)((ulong)uVar25 >> 0x30);
          uVar25 = CONCAT26(sVar28,CONCAT24(sVar27,CONCAT22(sVar26,sVar24)));
          sVar29 = (ushort)(~(byte)(puVar15[-0x20] >> 5) & 1) + (short)uVar30;
          sVar31 = (ushort)(~((byte)puVar15[-0x18] >> 5) & 1) + (short)((ulong)uVar30 >> 0x10);
          sVar32 = (ushort)(~((byte)puVar15[-0x10] >> 5) & 1) + (short)((ulong)uVar30 >> 0x20);
          sVar33 = (ushort)(~((byte)puVar15[-8] >> 5) & 1) + (short)((ulong)uVar30 >> 0x30);
          uVar30 = CONCAT26(sVar33,CONCAT24(sVar32,CONCAT22(sVar31,sVar29)));
          puVar15 = puVar15 + 0x80;
          sVar34 = (ushort)(~(byte)(uVar39 >> 5) & 1) + (short)uVar36;
          sVar37 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar36 >> 0x10);
          sVar38 = (ushort)(~(byte)(*puVar19 >> 5) & 1) + (short)((ulong)uVar36 >> 0x20);
          sVar40 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar36 >> 0x30);
          uVar36 = CONCAT26(sVar40,CONCAT24(sVar38,CONCAT22(sVar37,sVar34)));
          sVar41 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar42;
          sVar43 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar42 >> 0x10);
          sVar44 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar42 >> 0x20);
          sVar45 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar42 >> 0x30);
          uVar42 = CONCAT26(sVar45,CONCAT24(sVar44,CONCAT22(sVar43,sVar41)));
        } while (uVar7 != uVar18);
        uVar39 = sVar34 + sVar24 + sVar37 + sVar26 + sVar38 + sVar27 + sVar40 + sVar28 +
                 sVar41 + sVar29 + sVar43 + sVar31 + sVar44 + sVar32 + sVar45 + sVar33;
        if (uVar7 < 5) goto LAB_010dc770;
      }
      uVar18 = (ulong)uVar39;
      uVar7 = 4;
      if ((param_4 & 3) != 0) {
        uVar7 = uVar22 & 3;
      }
      lVar13 = lVar16 * 0x10;
      lVar17 = uVar7 + lVar16;
      lVar16 = uVar14 - uVar7;
      lVar17 = lVar17 - uVar14;
      puVar15 = (ushort *)(lVar12 + lVar13 + 0x2e);
      do {
        puVar1 = puVar15 + -0x10;
        puVar19 = puVar15 + -8;
        lVar17 = lVar17 + 4;
        puVar2 = puVar15 + 8;
        uVar39 = *puVar15;
        puVar15 = puVar15 + 0x20;
        uVar35 = CONCAT14(~(byte)(uVar39 >> 5),
                          (uint)(CONCAT12(~(byte)(*puVar19 >> 5),(ushort)(~(byte)(*puVar1 >> 5) & 1)
                                         ) & 0x1ffff)) & 0x1ffffffff;
        sVar24 = (short)uVar35 + (short)uVar18;
        sVar26 = (short)(uVar35 >> 0x10) + (short)(uVar18 >> 0x10);
        sVar27 = (ushort)(byte)(uVar35 >> 0x20) + (short)(uVar18 >> 0x20);
        sVar28 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar18 >> 0x30);
        uVar18 = CONCAT26(sVar28,CONCAT24(sVar27,CONCAT22(sVar26,sVar24)));
      } while (lVar17 != 0);
      uVar39 = sVar24 + sVar26 + sVar27 + sVar28;
    }
LAB_010dc770:
    lVar13 = uVar14 - lVar16;
    puVar15 = (ushort *)(lVar12 + lVar16 * 0x10 + 0xe);
    do {
      lVar13 = lVar13 + -1;
      uVar39 = ((*puVar15 >> 5 ^ 0xffff) & 1) + uVar39;
      puVar15 = puVar15 + 8;
    } while (lVar13 != 0);
  }
  uVar23 = (uint)*(ushort *)((long)puVar10 + 0xe);
  if ((*(ushort *)((long)puVar10 + 0xe) >> 5 & 1) != 0) {
    uVar39 = (uVar11 - uVar39) + *(short *)(param_2 + 0x38);
  }
LAB_010dc7b0:
  *(undefined1 *)((long)puVar8 + 1) = *(undefined1 *)((long)puVar10 + 9);
  *(int *)((long)puVar8 + 0x2c) = param_3 + (short)uVar39 + 1;
  if ((uVar23 >> 9 & 1) == 0) {
    pcVar21 = (c_char *)**(long **)(lVar20 + 0x10);
    if (pcVar21 == (c_char *)0x0) {
      return puVar8;
    }
  }
  else {
    pcVar21 = (c_char *)*puVar10;
    uVar9 = strlen(pcVar21);
    pcVar21 = pcVar21 + uVar9;
    if ((uVar23 >> 2 & 1) != 0) {
      uVar9 = strlen(pcVar21 + 1);
      pcVar21 = pcVar21 + uVar9 + 1;
    }
    pcVar21 = pcVar21 + 1;
  }
  uVar9 = strlen(pcVar21);
  uVar22 = uVar9 & 0x3fffffff;
  if ((uVar22 == 0) ||
     (puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,uVar22 + 0x49),
     puVar10 == (undefined8 *)0x0)) {
    return puVar8;
  }
  dest = (____u8)(puVar10 + 9);
  puVar10[8] = 0;
  puVar10[1] = 0;
  *puVar10 = 0;
  puVar10[3] = 0;
  puVar10[2] = 0;
  *(undefined1 *)puVar10 = 0x70;
  puVar10[5] = 0;
  puVar10[4] = 0;
  puVar10[7] = 0;
  puVar10[6] = 0;
  *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
  puVar10[1] = dest;
  memcpyFast(dest,pcVar21,uVar22);
  dest[uVar22] = 0;
  *(undefined4 *)(puVar10 + 5) = 1;
  puVar10[2] = puVar8;
  *(undefined4 *)((long)puVar10 + 4) = 0x1100;
  return puVar10;
}

