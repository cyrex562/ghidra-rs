
undefined8 unixShmLock(long param_1,uint param_2,int param_3,uint param_4)

{
  undefined8 *puVar1;
  long lVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  ushort uVar11;
  ushort uVar12;
  int iVar13;
  ushort uVar14;
  ushort uVar15;
  long lVar16;
  long lVar17;
  ushort uVar18;
  ulong uVar19;
  undefined8 *puVar20;
  ulong uVar21;
  long *plVar22;
  long lVar23;
  undefined1 uVar24;
  byte bVar25;
  byte bVar27;
  byte bVar28;
  byte bVar29;
  ulong uVar26;
  byte bVar30;
  byte bVar32;
  byte bVar33;
  byte bVar34;
  ulong uVar31;
  uint uVar35;
  int iVar36;
  int iVar37;
  uint5 uVar38;
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  uint5 uVar41;
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined8 uVar44;
  undefined4 local_60 [2];
  long local_58;
  long lStack_50;
  
  plVar22 = *(long **)(param_1 + 0x40);
  uVar35 = param_3 + param_2;
  uVar4 = 1 << (ulong)(param_2 & 0x1f);
  lVar23 = *plVar22;
  uVar5 = (1 << (ulong)(uVar35 & 0x1f)) - uVar4;
  lVar2 = lVar23 + 0x40;
  uVar11 = (ushort)uVar5;
  if ((param_4 & 1) == 0) {
    if ((param_4 >> 2 & 1) != 0) {
      uVar14 = *(ushort *)((long)plVar22 + 0x12);
      if ((uVar5 & uVar14) != 0) {
        return 0;
      }
      iVar13 = *(int *)(lVar2 + (long)(int)param_2 * 4);
      if (iVar13 < 0) {
        return 5;
      }
      if (iVar13 == 0) {
        iVar13 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
        if (iVar13 < 0) {
          iVar13 = 0;
        }
        else {
          local_58 = (long)(int)(param_2 + 0x78);
          lStack_50 = (long)param_3;
          local_60[0] = 0;
          iVar13 = (*(code *)PTR_fcntl64_011187c0)(iVar13,6,local_60);
          if (iVar13 == -1) {
            return 5;
          }
          uVar14 = *(ushort *)((long)plVar22 + 0x12);
          iVar13 = *(int *)(lVar2 + (long)(int)param_2 * 4);
        }
      }
      *(ushort *)((long)plVar22 + 0x12) = uVar14 | uVar11;
      *(int *)(lVar2 + (long)(int)param_2 * 4) = iVar13 + 1;
      return 0;
    }
    if (0 < param_3) {
      lVar16 = (long)(int)param_2;
      do {
        if (((*(ushort *)((long)plVar22 + 0x14) >> (ulong)((uint)lVar16 & 0x1f) & 1) == 0) &&
           (*(int *)(lVar2 + lVar16 * 4) != 0)) {
          return 5;
        }
        lVar16 = lVar16 + 1;
      } while (lVar16 < (int)uVar35);
    }
    iVar13 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
    if (-1 < iVar13) {
      local_58 = (long)(int)(param_2 + 0x78);
      local_60[0] = 1;
      lStack_50 = (long)param_3;
      iVar13 = (*(code *)PTR_fcntl64_011187c0)(iVar13,6,local_60);
      if (iVar13 == -1) {
        return 5;
      }
    }
    *(ushort *)((long)plVar22 + 0x14) = *(ushort *)((long)plVar22 + 0x14) | uVar11;
    if (param_3 < 1) {
      return 0;
    }
    if ((int)uVar35 <= (int)(param_2 + 1)) {
      uVar35 = param_2 + 1;
    }
    fastMemset((____u8)(lVar23 + (long)(int)param_2 * 4 + 0x40),0xff,
               (ulong)(uVar35 + ~param_2) * 4 + 4);
    return 0;
  }
  uVar14 = *(ushort *)((long)plVar22 + 0x14);
  uVar15 = *(ushort *)((long)plVar22 + 0x12);
  if ((uVar5 & (uVar15 | uVar14)) == 0) {
    return 0;
  }
  if (0 < param_3) {
    lVar16 = (long)(int)param_2;
    lVar17 = (long)(int)uVar35;
    lVar3 = lVar17;
    if (lVar17 < lVar16 + 1) {
      lVar3 = lVar16 + 1;
    }
    uVar19 = lVar3 - lVar16;
    if (uVar19 < 8) {
      uVar18 = 1;
LAB_0104d194:
      do {
        uVar35 = (uint)lVar16;
        lVar23 = lVar16 * 4;
        lVar16 = lVar16 + 1;
        uVar12 = 0;
        if (*(int *)(lVar2 + lVar23) <= (int)(uVar15 >> (ulong)(uVar35 & 0x1f) & 1)) {
          uVar12 = uVar18;
        }
        uVar18 = uVar12;
      } while (lVar16 < lVar17);
    }
    else {
      uVar26 = 0;
      uVar31 = 0;
      uVar24 = (undefined1)(uVar15 >> 8);
      lVar3 = lVar16 * 4;
      iVar13 = param_2 + 1;
      iVar36 = param_2 + 2;
      iVar37 = param_2 + 3;
      lVar16 = (uVar19 & 0xfffffffffffffff8) + lVar16;
      puVar20 = (undefined8 *)(lVar23 + lVar3 + 0x50);
      uVar21 = uVar19 & 0xfffffffffffffff8;
      uVar35 = param_2;
      do {
        auVar39._0_4_ = -uVar35;
        auVar39._4_4_ = -iVar13;
        auVar39._8_4_ = -iVar36;
        auVar39._12_4_ = -iVar37;
        auVar42._0_4_ = -4 - uVar35;
        auVar42._4_4_ = -4 - iVar13;
        auVar42._8_4_ = -4 - iVar36;
        auVar42._12_4_ = -4 - iVar37;
        uVar21 = uVar21 - 8;
        puVar1 = puVar20 + -2;
        puVar6 = puVar20 + -1;
        puVar7 = puVar20 + 1;
        uVar44 = *puVar20;
        uVar35 = uVar35 + 8;
        iVar13 = iVar13 + 8;
        iVar36 = iVar36 + 8;
        iVar37 = iVar37 + 8;
        puVar20 = puVar20 + 4;
        auVar40._2_2_ = 0;
        auVar40._0_2_ = uVar15;
        auVar40[4] = (char)uVar15;
        auVar40[5] = uVar24;
        auVar40._6_2_ = 0;
        auVar40._8_2_ = uVar15;
        auVar40._10_2_ = 0;
        auVar40._12_2_ = uVar15;
        auVar40._14_2_ = 0;
        auVar40 = NEON_ushl(auVar40,auVar39,4);
        auVar43._2_2_ = 0;
        auVar43._0_2_ = uVar15;
        auVar43[4] = (char)uVar15;
        auVar43[5] = uVar24;
        auVar43._6_2_ = 0;
        auVar43._8_2_ = uVar15;
        auVar43._10_2_ = 0;
        auVar43._12_2_ = uVar15;
        auVar43._14_2_ = 0;
        auVar43 = NEON_ushl(auVar43,auVar42,4);
        uVar38 = CONCAT14(auVar40[4],(uint)(auVar40[0] & 1)) & 0x1ffffffff;
        uVar41 = CONCAT14(auVar43[4],(uint)(auVar43[0] & 1)) & 0x1ffffffff;
        bVar25 = (byte)uVar26 | -((int)uVar38 < (int)*puVar1);
        bVar27 = (byte)(uVar26 >> 0x10) |
                 -((int)(uint)(byte)(uVar38 >> 0x20) < (int)((ulong)*puVar1 >> 0x20));
        bVar28 = (byte)(uVar26 >> 0x20) | -((int)(uint)(auVar40[8] & 1) < (int)*puVar6);
        bVar29 = (byte)(uVar26 >> 0x30) |
                 -((int)(uint)(auVar40[0xc] & 1) < (int)((ulong)*puVar6 >> 0x20));
        uVar26 = (ulong)CONCAT16(bVar29,(uint6)CONCAT14(bVar28,(uint)CONCAT12(bVar27,(ushort)bVar25)
                                                       ));
        bVar30 = (byte)uVar31 | -((int)uVar41 < (int)uVar44);
        bVar32 = (byte)(uVar31 >> 0x10) |
                 -((int)(uint)(byte)(uVar41 >> 0x20) < (int)((ulong)uVar44 >> 0x20));
        bVar33 = (byte)(uVar31 >> 0x20) | -((int)(uint)(auVar43[8] & 1) < (int)*puVar7);
        bVar34 = (byte)(uVar31 >> 0x30) |
                 -((int)(uint)(auVar43[0xc] & 1) < (int)((ulong)*puVar7 >> 0x20));
        uVar31 = (ulong)CONCAT16(bVar34,(uint6)CONCAT14(bVar33,(uint)CONCAT12(bVar32,(ushort)bVar30)
                                                       ));
      } while (uVar21 != 0);
      sVar8 = -(ushort)((short)((ushort)(bVar32 | bVar27) << 0xf) < 0);
      sVar9 = -(ushort)((short)((ushort)(bVar33 | bVar28) << 0xf) < 0);
      sVar10 = -(ushort)((short)((ushort)(bVar34 | bVar29) << 0xf) < 0);
      uVar18 = NEON_umaxv(CONCAT17((char)((ushort)sVar10 >> 8),
                                   CONCAT16((char)sVar10,
                                            CONCAT15((char)((ushort)sVar9 >> 8),
                                                     CONCAT14((char)sVar9,
                                                              CONCAT13((char)((ushort)sVar8 >> 8),
                                                                       CONCAT12((char)sVar8,
                                                                                -(ushort)((short)((
                                                  ushort)(bVar30 | bVar25) << 0xf) < 0))))))),2);
      uVar18 = (uVar18 ^ 0xffff) & 1;
      if (uVar19 != (uVar19 & 0xfffffffffffffff8)) goto LAB_0104d194;
    }
    if (uVar18 == 0) {
      if ((uVar4 & uVar15) != 0) {
        *(int *)(lVar2 + (long)(int)param_2 * 4) = *(int *)(lVar2 + (long)(int)param_2 * 4) + -1;
      }
      goto LAB_0104d22c;
    }
  }
  iVar13 = *(int *)(*(long *)(*(long *)(param_1 + 0x10) + 0x38) + 0x18);
  if (-1 < iVar13) {
    local_58 = (long)(int)(param_2 + 0x78);
    lStack_50 = (long)param_3;
    local_60[0] = 2;
    iVar13 = (*(code *)PTR_fcntl64_011187c0)(iVar13,6,local_60);
    if (iVar13 == -1) {
      return 5;
    }
  }
  fastMemset((____u8)(lVar2 + (long)(int)param_2 * 4),0,(long)param_3 << 2);
  uVar14 = *(ushort *)((long)plVar22 + 0x14);
  uVar15 = *(ushort *)((long)plVar22 + 0x12);
LAB_0104d22c:
  *(ushort *)((long)plVar22 + 0x14) = uVar14 & (uVar11 ^ 0xffff);
  *(ushort *)((long)plVar22 + 0x12) = uVar15 & (uVar11 ^ 0xffff);
  return 0;
}

