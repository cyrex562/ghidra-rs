
void codeDeferredSeek(undefined8 *param_1,long param_2,undefined4 param_3,undefined4 param_4)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  long *plVar7;
  ulong uVar8;
  ushort uVar9;
  int iVar10;
  ____u8 dest;
  ushort *puVar11;
  ulong uVar12;
  ushort *puVar13;
  ulong uVar14;
  undefined8 uVar15;
  undefined4 *puVar16;
  ulong uVar17;
  ulong uVar18;
  long lVar19;
  long lVar20;
  long lVar21;
  long lVar22;
  long *plVar23;
  long lVar24;
  long *plVar25;
  long lVar26;
  short sVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  short sVar31;
  short sVar33;
  short sVar34;
  undefined8 uVar32;
  short sVar35;
  short sVar36;
  uint5 uVar37;
  short sVar39;
  short sVar40;
  ushort uVar41;
  undefined8 uVar38;
  short sVar42;
  short sVar43;
  short sVar45;
  short sVar46;
  undefined8 uVar44;
  short sVar47;
  
  plVar25 = (long *)*param_1;
  plVar23 = (long *)plVar25[2];
  *(byte *)((long)param_1 + 0x44) = *(byte *)((long)param_1 + 0x44) | 1;
  iVar10 = (int)plVar23[0x13];
  if (iVar10 < *(int *)((long)plVar23 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar23[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar23 + 0x13) = iVar10 + 1;
    *puVar16 = 0x8b;
    puVar16[1] = param_4;
    puVar16[2] = 0;
    puVar16[3] = param_3;
    *(undefined8 *)(puVar16 + 4) = 0;
    uVar9 = *(ushort *)((long)param_1 + 0x3c);
  }
  else {
    growOp3(plVar23,0x8b,param_4,0);
    uVar9 = *(ushort *)((long)param_1 + 0x3c);
  }
  if ((uVar9 >> 5 & 1) != 0) {
    plVar7 = plVar25;
    if ((long *)plVar25[0x14] != (long *)0x0) {
      plVar7 = (long *)plVar25[0x14];
    }
    if ((int)plVar7[0xe] == 0) {
      lVar24 = *(long *)(param_2 + 0x18);
      lVar26 = (long)*(short *)(lVar24 + 0x36) * 4;
      if (*plVar25 == 0) {
        dest = (____u8)sqlite3Malloc(lVar26 + 4);
      }
      else {
        dest = (____u8)sqlite3DbMallocRawNN(*plVar25,lVar26 + 4);
      }
      if (dest != (____u8)0x0) {
        fastMemset(dest,0,lVar26 + 4);
        uVar9 = *(ushort *)(param_2 + 0x60);
        *(int *)dest = (int)*(short *)(lVar24 + 0x36);
        if (1 < uVar9) {
          lVar26 = *(long *)(param_2 + 8);
          uVar14 = 0;
          uVar17 = (ulong)(uVar9 - 1);
          do {
            while( true ) {
              uVar9 = *(ushort *)(lVar26 + uVar14 * 2);
              uVar18 = (ulong)(short)uVar9;
              if (((long)uVar18 < 0) || ((*(uint *)(lVar24 + 0x30) >> 5 & 1) == 0)) break;
              lVar19 = *(long *)(lVar24 + 8);
              if (uVar9 == 0) {
                uVar18 = 0;
                uVar41 = 0;
              }
              else {
                if (uVar9 < 5) {
                  lVar20 = 0;
                  uVar41 = 0;
                }
                else {
                  if (uVar9 < 0x11) {
                    lVar20 = 0;
                    uVar41 = 0;
                  }
                  else {
                    uVar15 = 0;
                    uVar32 = 0;
                    uVar38 = 0;
                    uVar44 = 0;
                    puVar11 = (ushort *)(lVar19 + 0x8e);
                    uVar8 = 0x10;
                    if ((uVar9 & 0xf) != 0) {
                      uVar8 = uVar18 & 0xf;
                    }
                    lVar20 = uVar18 - uVar8;
                    uVar12 = uVar18;
                    do {
                      uVar12 = uVar12 - 0x10;
                      uVar41 = *puVar11;
                      puVar2 = puVar11 + 8;
                      puVar13 = puVar11 + 0x10;
                      puVar3 = puVar11 + 0x18;
                      puVar1 = puVar11 + 0x20;
                      puVar4 = puVar11 + 0x28;
                      puVar5 = puVar11 + 0x30;
                      puVar6 = puVar11 + 0x38;
                      sVar27 = (ushort)(~(byte)(puVar11[-0x40] >> 5) & 1) + (short)uVar15;
                      sVar28 = (ushort)(~((byte)puVar11[-0x38] >> 5) & 1) +
                               (short)((ulong)uVar15 >> 0x10);
                      sVar29 = (ushort)(~((byte)puVar11[-0x30] >> 5) & 1) +
                               (short)((ulong)uVar15 >> 0x20);
                      sVar30 = (ushort)(~(byte)(puVar11[-0x28] >> 5) & 1) +
                               (short)((ulong)uVar15 >> 0x30);
                      uVar15 = CONCAT26(sVar30,CONCAT24(sVar29,CONCAT22(sVar28,sVar27)));
                      sVar31 = (ushort)(~(byte)(puVar11[-0x20] >> 5) & 1) + (short)uVar32;
                      sVar33 = (ushort)(~((byte)puVar11[-0x18] >> 5) & 1) +
                               (short)((ulong)uVar32 >> 0x10);
                      sVar34 = (ushort)(~((byte)puVar11[-0x10] >> 5) & 1) +
                               (short)((ulong)uVar32 >> 0x20);
                      sVar35 = (ushort)(~((byte)puVar11[-8] >> 5) & 1) +
                               (short)((ulong)uVar32 >> 0x30);
                      uVar32 = CONCAT26(sVar35,CONCAT24(sVar34,CONCAT22(sVar33,sVar31)));
                      puVar11 = puVar11 + 0x80;
                      sVar36 = (ushort)(~(byte)(uVar41 >> 5) & 1) + (short)uVar38;
                      sVar39 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar38 >> 0x10);
                      sVar40 = (ushort)(~(byte)(*puVar13 >> 5) & 1) + (short)((ulong)uVar38 >> 0x20)
                      ;
                      sVar42 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar38 >> 0x30);
                      uVar38 = CONCAT26(sVar42,CONCAT24(sVar40,CONCAT22(sVar39,sVar36)));
                      sVar43 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar44;
                      sVar45 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar44 >> 0x10);
                      sVar46 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar44 >> 0x20);
                      sVar47 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar44 >> 0x30);
                      uVar44 = CONCAT26(sVar47,CONCAT24(sVar46,CONCAT22(sVar45,sVar43)));
                    } while (uVar8 != uVar12);
                    uVar41 = sVar36 + sVar27 + sVar39 + sVar28 + sVar40 + sVar29 + sVar42 + sVar30 +
                             sVar43 + sVar31 + sVar45 + sVar33 + sVar46 + sVar34 + sVar47 + sVar35;
                    if (uVar8 < 5) goto LAB_010d1224;
                  }
                  uVar12 = (ulong)uVar41;
                  uVar8 = 4;
                  if ((uVar9 & 3) != 0) {
                    uVar8 = uVar18 & 3;
                  }
                  lVar21 = lVar20 * 0x10;
                  lVar22 = uVar8 + lVar20;
                  lVar20 = uVar18 - uVar8;
                  lVar22 = lVar22 - uVar18;
                  puVar11 = (ushort *)(lVar19 + lVar21 + 0x2e);
                  do {
                    puVar1 = puVar11 + -0x10;
                    puVar13 = puVar11 + -8;
                    lVar22 = lVar22 + 4;
                    puVar2 = puVar11 + 8;
                    uVar41 = *puVar11;
                    puVar11 = puVar11 + 0x20;
                    uVar37 = CONCAT14(~(byte)(uVar41 >> 5),
                                      (uint)(CONCAT12(~(byte)(*puVar13 >> 5),
                                                      (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff
                                            )) & 0x1ffffffff;
                    sVar27 = (short)uVar37 + (short)uVar12;
                    sVar28 = (short)(uVar37 >> 0x10) + (short)(uVar12 >> 0x10);
                    sVar29 = (ushort)(byte)(uVar37 >> 0x20) + (short)(uVar12 >> 0x20);
                    sVar30 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar12 >> 0x30);
                    uVar12 = CONCAT26(sVar30,CONCAT24(sVar29,CONCAT22(sVar28,sVar27)));
                  } while (lVar22 != 0);
                  uVar41 = sVar27 + sVar28 + sVar29 + sVar30;
                }
LAB_010d1224:
                lVar21 = uVar18 - lVar20;
                puVar11 = (ushort *)(lVar19 + lVar20 * 0x10 + 0xe);
                do {
                  lVar21 = lVar21 + -1;
                  uVar41 = ((*puVar11 >> 5 ^ 0xffff) & 1) + uVar41;
                  puVar11 = puVar11 + 8;
                } while (lVar21 != 0);
              }
              if ((*(ushort *)(lVar19 + uVar18 * 0x10 + 0xe) >> 5 & 1) != 0) {
                uVar41 = (uVar9 - uVar41) + *(short *)(lVar24 + 0x38);
              }
LAB_010d1074:
              uVar14 = uVar14 + 1;
              *(int *)(dest + (long)(short)uVar41 * 4 + 4) = (int)uVar14;
              if (uVar14 == uVar17) goto LAB_010d1258;
            }
            uVar41 = uVar9;
            if (-1 < (short)uVar9) goto LAB_010d1074;
            uVar14 = uVar14 + 1;
          } while (uVar14 != uVar17);
        }
LAB_010d1258:
        lVar24 = *plVar23;
        if (*(char *)(lVar24 + 99) == '\0') {
          lVar24 = plVar23[0x12] + (long)(int)plVar23[0x13] * 0x18;
          if (*(char *)(lVar24 + -0x17) != '\0') {
            vdbeChangeP4Full(plVar23,lVar24 + -0x18,dest,0xfffffff1);
            return;
          }
          *(____u8 *)(lVar24 + -8) = dest;
          *(undefined1 *)(lVar24 + -0x17) = 0xf1;
        }
        else {
          if (*(long *)(lVar24 + 0x2f8) != 0) {
            measureAllocationSize(lVar24,dest);
            return;
          }
          if (*(____u8 *)(lVar24 + 0x1e8) <= dest) {
LAB_010d12e4:
            if (sqlite3Config != 0) {
              iVar10 = (*DAT_01118580)(dest);
              sqlite3Stat = sqlite3Stat - iVar10;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
                    /* WARNING: Could not recover jumptable at 0x010d133c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
            (*DAT_01118570)(dest);
            return;
          }
          if (dest < *(____u8 *)(lVar24 + 0x1d8)) {
            if (dest < *(____u8 *)(lVar24 + 0x1e0)) goto LAB_010d12e4;
            uVar15 = *(undefined8 *)(lVar24 + 0x1c0);
            *(____u8 *)(lVar24 + 0x1c0) = dest;
            *(undefined8 *)dest = uVar15;
          }
          else {
            uVar15 = *(undefined8 *)(lVar24 + 0x1d0);
            *(____u8 *)(lVar24 + 0x1d0) = dest;
            *(undefined8 *)dest = uVar15;
          }
        }
      }
    }
  }
  return;
}

