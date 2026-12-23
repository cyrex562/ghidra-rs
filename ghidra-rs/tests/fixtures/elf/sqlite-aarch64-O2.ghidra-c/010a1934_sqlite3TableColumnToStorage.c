
uint sqlite3TableColumnToStorage(long param_1,uint param_2)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ulong uVar7;
  uint uVar8;
  ulong uVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  ushort *puVar14;
  ulong uVar15;
  ushort *puVar16;
  short sVar17;
  uint uVar18;
  short sVar20;
  short sVar21;
  undefined8 uVar19;
  short sVar22;
  short sVar23;
  short sVar25;
  short sVar26;
  undefined8 uVar24;
  short sVar27;
  short sVar28;
  uint5 uVar29;
  short sVar31;
  short sVar32;
  ushort uVar33;
  undefined8 uVar30;
  short sVar34;
  short sVar35;
  short sVar37;
  short sVar38;
  undefined8 uVar36;
  short sVar39;
  
  if ((param_2 >> 0xf & 1) != 0) {
    return param_2;
  }
  if ((*(uint *)(param_1 + 0x30) >> 5 & 1) == 0) {
    return param_2;
  }
  uVar8 = (uint)(short)param_2;
  uVar9 = (ulong)uVar8;
  lVar10 = *(long *)(param_1 + 8);
  if ((param_2 & 0xffff) == 0) {
    uVar18 = 0;
    goto LAB_010a1ae8;
  }
  if ((param_2 & 0xffff) < 5) {
    lVar11 = 0;
    uVar18 = 0;
  }
  else {
    if ((param_2 & 0xffff) < 0x11) {
      lVar11 = 0;
      uVar33 = 0;
    }
    else {
      uVar19 = 0;
      uVar24 = 0;
      uVar30 = 0;
      uVar36 = 0;
      puVar14 = (ushort *)(lVar10 + 0x8e);
      uVar7 = 0x10;
      if ((uVar8 & 0xf) != 0) {
        uVar7 = uVar9 & 0xf;
      }
      lVar11 = uVar9 - uVar7;
      uVar15 = uVar9;
      do {
        uVar15 = uVar15 - 0x10;
        uVar33 = *puVar14;
        puVar2 = puVar14 + 8;
        puVar16 = puVar14 + 0x10;
        puVar3 = puVar14 + 0x18;
        puVar1 = puVar14 + 0x20;
        puVar4 = puVar14 + 0x28;
        puVar5 = puVar14 + 0x30;
        puVar6 = puVar14 + 0x38;
        sVar17 = (ushort)(~(byte)(puVar14[-0x40] >> 5) & 1) + (short)uVar19;
        sVar20 = (ushort)(~((byte)puVar14[-0x38] >> 5) & 1) + (short)((ulong)uVar19 >> 0x10);
        sVar21 = (ushort)(~((byte)puVar14[-0x30] >> 5) & 1) + (short)((ulong)uVar19 >> 0x20);
        sVar22 = (ushort)(~(byte)(puVar14[-0x28] >> 5) & 1) + (short)((ulong)uVar19 >> 0x30);
        uVar19 = CONCAT26(sVar22,CONCAT24(sVar21,CONCAT22(sVar20,sVar17)));
        sVar23 = (ushort)(~(byte)(puVar14[-0x20] >> 5) & 1) + (short)uVar24;
        sVar25 = (ushort)(~((byte)puVar14[-0x18] >> 5) & 1) + (short)((ulong)uVar24 >> 0x10);
        sVar26 = (ushort)(~((byte)puVar14[-0x10] >> 5) & 1) + (short)((ulong)uVar24 >> 0x20);
        sVar27 = (ushort)(~((byte)puVar14[-8] >> 5) & 1) + (short)((ulong)uVar24 >> 0x30);
        uVar24 = CONCAT26(sVar27,CONCAT24(sVar26,CONCAT22(sVar25,sVar23)));
        puVar14 = puVar14 + 0x80;
        sVar28 = (ushort)(~(byte)(uVar33 >> 5) & 1) + (short)uVar30;
        sVar31 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar30 >> 0x10);
        sVar32 = (ushort)(~(byte)(*puVar16 >> 5) & 1) + (short)((ulong)uVar30 >> 0x20);
        sVar34 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar30 >> 0x30);
        uVar30 = CONCAT26(sVar34,CONCAT24(sVar32,CONCAT22(sVar31,sVar28)));
        sVar35 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar36;
        sVar37 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar36 >> 0x10);
        sVar38 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar36 >> 0x20);
        sVar39 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar36 >> 0x30);
        uVar36 = CONCAT26(sVar39,CONCAT24(sVar38,CONCAT22(sVar37,sVar35)));
      } while (uVar7 != uVar15);
      uVar33 = sVar28 + sVar17 + sVar31 + sVar20 + sVar32 + sVar21 + sVar34 + sVar22 +
               sVar35 + sVar23 + sVar37 + sVar25 + sVar38 + sVar26 + sVar39 + sVar27;
      uVar18 = (uint)uVar33;
      if (uVar7 < 5) goto LAB_010a1ac4;
    }
    uVar15 = (ulong)uVar33;
    uVar7 = 4;
    if ((uVar8 & 3) != 0) {
      uVar7 = uVar9 & 3;
    }
    lVar12 = lVar11 * 0x10;
    lVar13 = uVar7 + lVar11;
    lVar11 = uVar9 - uVar7;
    lVar13 = lVar13 - uVar9;
    puVar14 = (ushort *)(lVar10 + lVar12 + 0x2e);
    do {
      puVar1 = puVar14 + -0x10;
      puVar16 = puVar14 + -8;
      lVar13 = lVar13 + 4;
      puVar2 = puVar14 + 8;
      uVar33 = *puVar14;
      puVar14 = puVar14 + 0x20;
      uVar29 = CONCAT14(~(byte)(uVar33 >> 5),
                        (uint)(CONCAT12(~(byte)(*puVar16 >> 5),(ushort)(~(byte)(*puVar1 >> 5) & 1))
                              & 0x1ffff)) & 0x1ffffffff;
      sVar17 = (short)uVar29 + (short)uVar15;
      sVar20 = (short)(uVar29 >> 0x10) + (short)(uVar15 >> 0x10);
      sVar21 = (ushort)(byte)(uVar29 >> 0x20) + (short)(uVar15 >> 0x20);
      sVar22 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar15 >> 0x30);
      uVar15 = CONCAT26(sVar22,CONCAT24(sVar21,CONCAT22(sVar20,sVar17)));
    } while (lVar13 != 0);
    uVar18 = (uint)(ushort)(sVar17 + sVar20 + sVar21 + sVar22);
  }
LAB_010a1ac4:
  lVar12 = uVar9 - lVar11;
  puVar14 = (ushort *)(lVar10 + lVar11 * 0x10 + 0xe);
  do {
    lVar12 = lVar12 + -1;
    uVar18 = ((*puVar14 >> 5 ^ 0xffffffff) & 1) + uVar18;
    puVar14 = puVar14 + 8;
  } while (lVar12 != 0);
LAB_010a1ae8:
  if ((*(ushort *)(lVar10 + uVar9 * 0x10 + 0xe) >> 5 & 1) == 0) {
    return uVar18;
  }
  return (param_2 - uVar18) + (uint)*(ushort *)(param_1 + 0x38);
}

