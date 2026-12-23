
uint FUN_1400b1f20(longlong *param_1,undefined8 *param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  byte bVar3;
  ushort uVar4;
  int iVar5;
  byte *pbVar6;
  longlong lVar7;
  uint uVar8;
  uint *puVar9;
  byte *pbVar10;
  uint uVar11;
  uint uVar12;
  uint *puVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  longlong lVar16;
  int *piVar17;
  uint uVar18;
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  short sVar27;
  short sVar28;
  short sVar29;
  undefined1 auVar24 [16];
  undefined1 auVar26 [16];
  undefined1 auVar25 [16];
  undefined1 auVar23 [16];
  short sVar34;
  short sVar35;
  short sVar36;
  undefined1 auVar31 [16];
  undefined1 auVar33 [16];
  undefined1 auVar32 [16];
  undefined1 auVar30 [16];
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  longlong local_60 [5];
  
  uVar12 = 0;
  if (((*(byte *)(*param_1 + 0x31) & 0x40) != 0) && (*(char *)((longlong)param_2 + 0x3f) == '\0')) {
    uVar12 = 0;
    for (lVar16 = param_2[9]; lVar16 != 0; lVar16 = *(longlong *)(lVar16 + 8)) {
      uVar8 = *(uint *)(lVar16 + 0x28);
      if (0 < (int)uVar8) {
        if (uVar8 == 1) {
          uVar15 = 0;
        }
        else {
          piVar17 = (int *)(lVar16 + 0x50);
          uVar15 = 0;
          do {
            uVar18 = 1 << ((byte)piVar17[-4] & 0x1f);
            if (0x1f < piVar17[-4]) {
              uVar18 = 0xffffffff;
            }
            uVar11 = 1 << ((byte)*piVar17 & 0x1f);
            if (0x1f < *piVar17) {
              uVar11 = 0xffffffff;
            }
            uVar12 = uVar11 | uVar18 | uVar12;
            uVar15 = uVar15 + 2;
            piVar17 = piVar17 + 8;
          } while ((uVar8 & 0x7ffffffe) != uVar15);
          if ((uVar8 & 1) == 0) goto LAB_1400b1fb1;
        }
        iVar5 = *(int *)(lVar16 + 0x40 + uVar15 * 0x10);
        uVar8 = 1 << ((byte)iVar5 & 0x1f);
        if (0x1f < iVar5) {
          uVar8 = 0xffffffff;
        }
        uVar12 = uVar8 | uVar12;
      }
LAB_1400b1fb1:
    }
    pbVar6 = (byte *)*param_2;
    lVar16 = param_2[0xc];
    puVar13 = (uint *)(lVar16 + 0x50);
    if (*(longlong *)(lVar16 + 0x60) == 0) {
      puVar9 = (uint *)(lVar16 + 0x54);
    }
    else {
      bVar3 = *pbVar6;
      if (bVar3 == 0) {
        uVar8 = 0;
      }
      else {
        uVar8 = 0;
        pbVar10 = pbVar6;
        do {
          pbVar10 = pbVar10 + 1;
          uVar8 = ((byte)(&DAT_1400fd2b0)[bVar3] + uVar8) * -0x61c8864f;
          bVar3 = *pbVar10;
        } while (bVar3 != 0);
      }
      puVar13 = (uint *)(*(longlong *)(lVar16 + 0x60) +
                        ((ulonglong)uVar8 % (ulonglong)*puVar13) * 0x10);
      puVar9 = puVar13;
    }
    uVar8 = *puVar9;
    puVar9 = (uint *)&DAT_14011eb38;
    if (uVar8 != 0) {
      puVar13 = puVar13 + 2;
LAB_1400b20a5:
      puVar13 = *(uint **)puVar13;
      uVar8 = uVar8 - 1;
      lVar16 = 0;
      do {
        bVar3 = *(byte *)(*(longlong *)(puVar13 + 6) + lVar16);
        if (bVar3 == pbVar6[lVar16]) {
          if ((ulonglong)bVar3 == 0) {
            puVar9 = puVar13;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar3] != (&DAT_1400fd2b0)[pbVar6[lVar16]]) goto LAB_1400b20e5;
        lVar16 = lVar16 + 1;
      } while( true );
    }
LAB_1400b20ee:
    lVar16 = *(longlong *)(puVar9 + 4);
    if (lVar16 != 0) {
      do {
        local_60[0] = 0;
        FUN_1400b4340(param_1,(longlong)param_2,lVar16,local_60,(undefined8 *)0x0);
        if (local_60[0] != 0) {
          uVar4 = *(ushort *)(local_60[0] + 0x5e);
          if ((ulonglong)uVar4 != 0) {
            lVar7 = *(longlong *)(local_60[0] + 8);
            if (uVar4 < 8) {
              uVar15 = 0;
            }
            else {
              uVar8 = uVar4 & 0xfffffff8;
              uVar15 = (ulonglong)uVar8;
              auVar19 = ZEXT416(uVar12);
              auVar21 = (undefined1  [16])0x0;
              uVar14 = 0;
              do {
                uVar1 = *(ulonglong *)(lVar7 + uVar14);
                uVar2 = *(ulonglong *)(lVar7 + 8 + uVar14);
                sVar29 = (short)(uVar1 >> 0x30);
                auVar26._8_4_ = 0;
                auVar26._0_8_ = uVar1;
                sVar28 = (short)(uVar1 >> 0x20);
                auVar25._8_2_ = 0;
                auVar25._0_8_ = uVar1;
                sVar27 = (short)(uVar1 >> 0x10);
                auVar37._0_2_ = -(ushort)(0x1f < (short)uVar1);
                auVar37._2_2_ = -(ushort)(0x1f < (short)uVar1);
                auVar37._4_2_ = -(ushort)(0x1f < sVar27);
                auVar37._6_2_ = -(ushort)(0x1f < sVar27);
                auVar37._8_2_ = -(ushort)(0x1f < sVar28);
                auVar37._10_2_ = -(ushort)(0x1f < sVar28);
                auVar37._12_2_ = -(ushort)(0x1f < sVar29);
                auVar37._14_2_ = -(ushort)(0x1f < sVar29);
                sVar36 = (short)(uVar2 >> 0x30);
                auVar33._8_4_ = 0;
                auVar33._0_8_ = uVar2;
                sVar35 = (short)(uVar2 >> 0x20);
                auVar32._8_2_ = 0;
                auVar32._0_8_ = uVar2;
                sVar34 = (short)(uVar2 >> 0x10);
                auVar38._0_2_ = -(ushort)(0x1f < (short)uVar2);
                auVar38._2_2_ = -(ushort)(0x1f < (short)uVar2);
                auVar38._4_2_ = -(ushort)(0x1f < sVar34);
                auVar38._6_2_ = -(ushort)(0x1f < sVar34);
                auVar38._8_2_ = -(ushort)(0x1f < sVar35);
                auVar38._10_2_ = -(ushort)(0x1f < sVar35);
                auVar38._12_2_ = -(ushort)(0x1f < sVar36);
                auVar38._14_2_ = -(ushort)(0x1f < sVar36);
                auVar26._12_2_ = sVar29;
                auVar26._14_2_ = sVar29;
                auVar25._12_4_ = auVar26._12_4_;
                auVar25._10_2_ = sVar28;
                auVar24._10_6_ = auVar25._10_6_;
                auVar24._8_2_ = sVar28;
                auVar24._0_8_ = uVar1;
                auVar23._8_8_ = auVar24._8_8_;
                auVar23._6_2_ = sVar27;
                auVar23._4_2_ = sVar27;
                auVar23._0_4_ = (int)uVar1;
                auVar33._12_2_ = sVar36;
                auVar33._14_2_ = sVar36;
                auVar32._12_4_ = auVar33._12_4_;
                auVar32._10_2_ = sVar35;
                auVar31._10_6_ = auVar32._10_6_;
                auVar31._8_2_ = sVar35;
                auVar31._0_8_ = uVar2;
                auVar30._8_8_ = auVar31._8_8_;
                auVar30._6_2_ = sVar34;
                auVar30._4_2_ = sVar34;
                auVar30._0_4_ = (int)uVar2;
                auVar20._0_4_ = (int)(float)((int)uVar1 * 0x800000 + 0x3f800000);
                auVar20._4_4_ = (int)(float)(auVar23._4_4_ * 0x800000 + 0x3f800000);
                auVar20._8_4_ = (int)(float)(auVar24._8_4_ * 0x800000 + 0x3f800000);
                auVar20._12_4_ = (int)(float)(auVar25._12_4_ * 0x800000 + 0x3f800000);
                auVar19 = auVar20 | auVar37 | auVar19;
                auVar22._0_4_ = (int)(float)((int)uVar2 * 0x800000 + 0x3f800000);
                auVar22._4_4_ = (int)(float)(auVar30._4_4_ * 0x800000 + 0x3f800000);
                auVar22._8_4_ = (int)(float)(auVar31._8_4_ * 0x800000 + 0x3f800000);
                auVar22._12_4_ = (int)(float)(auVar32._12_4_ * 0x800000 + 0x3f800000);
                auVar21 = auVar22 | auVar38 | auVar21;
                uVar14 = uVar14 + 0x10;
              } while (((uint)uVar4 * 2 & 0xfffffff0) != uVar14);
              auVar21 = auVar21 | auVar19;
              auVar19._0_8_ = auVar21._8_8_;
              auVar19._8_4_ = auVar21._8_4_;
              auVar19._12_4_ = auVar21._12_4_;
              uVar12 = SUB164(auVar19 | auVar21,4) | SUB164(auVar19 | auVar21,0);
              if (uVar8 == uVar4) goto LAB_1400b2120;
            }
            do {
              sVar27 = *(short *)(lVar7 + uVar15 * 2);
              uVar8 = 1 << ((byte)sVar27 & 0x1f);
              if (0x1f < sVar27) {
                uVar8 = 0xffffffff;
              }
              uVar12 = uVar12 | uVar8;
              uVar15 = uVar15 + 1;
            } while (uVar4 != uVar15);
          }
        }
LAB_1400b2120:
        lVar16 = *(longlong *)(lVar16 + 0x18);
      } while (lVar16 != 0);
    }
  }
  return uVar12;
LAB_1400b20e5:
  if (uVar8 == 0) goto LAB_1400b20ee;
  goto LAB_1400b20a5;
}

