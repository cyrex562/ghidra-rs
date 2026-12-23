
void FUN_1400b5050(ulonglong *param_1,int param_2,undefined8 *param_3,longlong param_4,
                  longlong *param_5,uint *param_6,int param_7,int param_8,int param_9)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong lVar7;
  int *piVar8;
  ulonglong *puVar9;
  longlong *plVar10;
  short sVar11;
  undefined1 *puVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  ulonglong uVar16;
  int iVar17;
  ulonglong uVar18;
  uint uVar19;
  uint uVar20;
  int iVar21;
  undefined8 *puVar22;
  byte *pbVar23;
  undefined8 *puVar24;
  ushort uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  short sVar28;
  longlong lVar29;
  longlong lVar30;
  ushort *puVar31;
  int iVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  short sVar38;
  short sVar39;
  short sVar40;
  short sVar41;
  short sVar42;
  short sVar43;
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  short sVar44;
  short sVar45;
  short sVar46;
  short sVar47;
  short sVar48;
  short sVar49;
  short sVar50;
  short sVar51;
  short sVar52;
  int local_a4;
  ulonglong local_a0;
  
  plVar5 = (longlong *)param_1[2];
  puVar22 = param_3;
  if (plVar5 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar5 = FUN_1400119b0((longlong *)param_1);
  }
  iVar32 = *(int *)((longlong)param_1 + 0x34);
  iVar17 = *(int *)((longlong)param_1 + 0x44);
  uVar3 = iVar17 - 1;
  *(uint *)((longlong)param_1 + 0x44) = uVar3;
  if (param_8 < 0) {
    bVar1 = *(byte *)((longlong)param_5 + 0x2c);
    puVar22 = (undefined8 *)(ulonglong)bVar1;
    iVar4 = (int)plVar5[0x13];
    lVar6 = (longlong)iVar4;
    if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar4 + 1;
      lVar7 = plVar5[0x12];
      *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x30;
      *(uint *)(lVar7 + 4 + lVar6 * 0x18) = (uint)bVar1;
      *(uint *)(lVar7 + 8 + lVar6 * 0x18) = uVar3;
      *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x30,(uint)bVar1,uVar3,0);
    }
  }
  uVar33 = (ulonglong)*(uint *)(param_5 + 5);
  if (0 < (int)*(uint *)(param_5 + 5)) {
    lVar6 = 0;
    do {
      uVar19 = param_6[lVar6];
      uVar2 = (ushort)uVar19;
      if ((-1 < (short)uVar2) && (lVar7 = *param_5, (*(uint *)(lVar7 + 0x30) & 0x20) != 0)) {
        uVar13 = uVar19 & 0x7fff;
        lVar30 = *(longlong *)(lVar7 + 8);
        if (uVar2 == 0) {
          uVar25 = 0;
        }
        else {
          if (uVar13 < 4) {
            uVar33 = 0;
            uVar25 = 0;
          }
          else {
            if (uVar13 < 0x10) {
              uVar25 = 0;
              uVar18 = 0;
            }
            else {
              uVar33 = (ulonglong)(uVar19 & 0x7ff0);
              sVar11 = 0;
              sVar28 = 0;
              sVar38 = 0;
              sVar40 = 0;
              sVar39 = 0;
              sVar41 = 0;
              sVar42 = 0;
              sVar43 = 0;
              lVar29 = 0;
              sVar44 = 0;
              sVar45 = 0;
              sVar46 = 0;
              sVar47 = 0;
              sVar48 = 0;
              sVar49 = 0;
              sVar50 = 0;
              sVar51 = 0;
              do {
                sVar44 = sVar44 + ((*(ushort *)(lVar30 + 0x12 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar45 = sVar45 + ((*(ushort *)(lVar30 + 0x2a + lVar29) ^ 0xffff) >> 5 & 1);
                sVar46 = sVar46 + ((*(ushort *)(lVar30 + 0x42 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar47 = sVar47 + ((*(ushort *)(lVar30 + 0x5a + lVar29) ^ 0xffff) >> 5 & 1);
                sVar48 = sVar48 + ((*(ushort *)(lVar30 + 0x72 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar49 = sVar49 + ((*(ushort *)(lVar30 + 0x8a + lVar29) ^ 0xffff) >> 5 & 1);
                sVar50 = sVar50 + ((*(ushort *)(lVar30 + 0xa2 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar51 = sVar51 + ((*(ushort *)(lVar30 + 0xba + lVar29) ^ 0xffff) >> 5 & 1);
                sVar11 = sVar11 + ((*(ushort *)(lVar30 + 0xd2 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar28 = sVar28 + ((*(ushort *)(lVar30 + 0xea + lVar29) ^ 0xffff) >> 5 & 1);
                sVar38 = sVar38 + ((*(ushort *)(lVar30 + 0x102 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar40 = sVar40 + ((*(ushort *)(lVar30 + 0x11a + lVar29) ^ 0xffff) >> 5 & 1);
                sVar39 = sVar39 + ((*(ushort *)(lVar30 + 0x132 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar41 = sVar41 + ((*(ushort *)(lVar30 + 0x14a + lVar29) ^ 0xffff) >> 5 & 1);
                sVar42 = sVar42 + ((*(ushort *)(lVar30 + 0x162 + lVar29) ^ 0xffff) >> 5 & 1);
                sVar43 = sVar43 + ((*(ushort *)(lVar30 + 0x17a + lVar29) ^ 0xffff) >> 5 & 1);
                lVar29 = lVar29 + 0x180;
              } while ((ulonglong)(uVar13 * 8 & 0xffffff80) * 3 != lVar29);
              uVar25 = sVar43 + sVar51 + sVar40 + sVar47 + sVar41 + sVar49 + sVar28 + sVar45 +
                       sVar42 + sVar50 + sVar38 + sVar46 + sVar39 + sVar48 + sVar11 + sVar44;
              if ((uVar19 & 0x7ff0) == uVar13) goto LAB_1400b547b;
              uVar18 = uVar33;
              if ((uVar19 & 0xc) == 0) goto LAB_1400b5449;
            }
            uVar33 = (ulonglong)(uVar19 & 0x7ffc);
            puVar31 = (ushort *)(lVar30 + uVar18 * 0x18 + 0x5a);
            lVar29 = uVar18 - uVar33;
            auVar36 = ZEXT216(uVar25);
            do {
              auVar35._0_2_ = auVar36._0_2_ + ((puVar31[-0x24] ^ 0xffff) >> 5 & 1);
              auVar35._2_2_ = auVar36._2_2_ + ((puVar31[-0x18] ^ 0xffff) >> 5 & 1);
              auVar35._4_2_ = auVar36._4_2_ + ((puVar31[-0xc] ^ 0xffff) >> 5 & 1);
              auVar35._6_2_ = auVar36._6_2_ + ((*puVar31 ^ 0xffff) >> 5 & 1);
              auVar35._8_2_ = auVar36._8_2_;
              auVar35._10_2_ = auVar36._10_2_;
              auVar35._12_2_ = auVar36._12_2_;
              auVar35._14_2_ = auVar36._14_2_;
              puVar31 = puVar31 + 0x30;
              lVar29 = lVar29 + 4;
              auVar36 = auVar35;
            } while (lVar29 != 0);
            uVar25 = auVar35._6_2_ + auVar35._2_2_ + auVar35._4_2_ + auVar35._0_2_;
            if ((uVar19 & 0x7ffc) == uVar13) goto LAB_1400b547b;
          }
LAB_1400b5449:
          lVar29 = uVar13 - uVar33;
          pbVar23 = (byte *)(lVar30 + uVar33 * 0x18 + 0x12);
          do {
            uVar25 = uVar25 + ((*pbVar23 & 0x20) == 0);
            pbVar23 = pbVar23 + 0x18;
            lVar29 = lVar29 + -1;
          } while (lVar29 != 0);
        }
LAB_1400b547b:
        if ((*(byte *)(lVar30 + 0x12 + (ulonglong)uVar13 * 0x18) & 0x20) == 0) {
          uVar2 = uVar25;
        }
        else {
          uVar2 = (uVar2 - uVar25) + *(short *)(lVar7 + 0x38);
        }
      }
      uVar19 = (int)(short)uVar2 + param_7 + 1;
      puVar22 = (undefined8 *)(ulonglong)uVar19;
      iVar4 = (int)plVar5[0x13];
      lVar7 = (longlong)iVar4;
      if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar4 + 1;
        lVar30 = plVar5[0x12];
        *(undefined4 *)(lVar30 + lVar7 * 0x18) = 0x32;
        *(uint *)(lVar30 + 4 + lVar7 * 0x18) = uVar19;
        *(uint *)(lVar30 + 8 + lVar7 * 0x18) = uVar3;
        *(undefined4 *)(lVar30 + 0xc + lVar7 * 0x18) = 0;
        *(undefined8 *)(lVar30 + 0x10 + lVar7 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0x32,uVar19,uVar3,0);
      }
      lVar6 = lVar6 + 1;
      uVar33 = (ulonglong)(int)param_5[5];
    } while (lVar6 < (longlong)uVar33);
  }
  uVar19 = iVar32 - 1;
  if (param_9 == 0) {
    if (param_4 == 0) {
      if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
        iVar32 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar32;
      }
      else {
        bVar1 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar1;
        iVar32 = *(int *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200);
      }
      uVar13 = *param_6;
      sVar28 = (short)uVar13;
      sVar11 = sVar28;
      if ((-1 < sVar28) && (lVar6 = *param_5, (*(uint *)(lVar6 + 0x30) & 0x20) != 0)) {
        uVar14 = uVar13 & 0x7fff;
        lVar7 = *(longlong *)(lVar6 + 8);
        if (sVar28 == 0) {
          sVar11 = 0;
        }
        else {
          if (uVar14 < 4) {
            uVar33 = 0;
            sVar11 = 0;
          }
          else {
            if (uVar14 < 0x10) {
              sVar11 = 0;
              uVar18 = 0;
            }
            else {
              uVar33 = (ulonglong)(uVar13 & 0x7ff0);
              sVar11 = 0;
              sVar38 = 0;
              sVar40 = 0;
              sVar39 = 0;
              sVar41 = 0;
              sVar42 = 0;
              sVar43 = 0;
              sVar44 = 0;
              lVar30 = 0;
              sVar45 = 0;
              sVar46 = 0;
              sVar47 = 0;
              sVar48 = 0;
              sVar49 = 0;
              sVar50 = 0;
              sVar51 = 0;
              sVar52 = 0;
              do {
                sVar45 = sVar45 + ((*(ushort *)(lVar7 + 0x12 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar46 = sVar46 + ((*(ushort *)(lVar7 + 0x2a + lVar30) ^ 0xffff) >> 5 & 1);
                sVar47 = sVar47 + ((*(ushort *)(lVar7 + 0x42 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar48 = sVar48 + ((*(ushort *)(lVar7 + 0x5a + lVar30) ^ 0xffff) >> 5 & 1);
                sVar49 = sVar49 + ((*(ushort *)(lVar7 + 0x72 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar50 = sVar50 + ((*(ushort *)(lVar7 + 0x8a + lVar30) ^ 0xffff) >> 5 & 1);
                sVar51 = sVar51 + ((*(ushort *)(lVar7 + 0xa2 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar52 = sVar52 + ((*(ushort *)(lVar7 + 0xba + lVar30) ^ 0xffff) >> 5 & 1);
                sVar11 = sVar11 + ((*(ushort *)(lVar7 + 0xd2 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar38 = sVar38 + ((*(ushort *)(lVar7 + 0xea + lVar30) ^ 0xffff) >> 5 & 1);
                sVar40 = sVar40 + ((*(ushort *)(lVar7 + 0x102 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar39 = sVar39 + ((*(ushort *)(lVar7 + 0x11a + lVar30) ^ 0xffff) >> 5 & 1);
                sVar41 = sVar41 + ((*(ushort *)(lVar7 + 0x132 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar42 = sVar42 + ((*(ushort *)(lVar7 + 0x14a + lVar30) ^ 0xffff) >> 5 & 1);
                sVar43 = sVar43 + ((*(ushort *)(lVar7 + 0x162 + lVar30) ^ 0xffff) >> 5 & 1);
                sVar44 = sVar44 + ((*(ushort *)(lVar7 + 0x17a + lVar30) ^ 0xffff) >> 5 & 1);
                lVar30 = lVar30 + 0x180;
              } while ((ulonglong)(uVar14 * 8 & 0xffffff80) * 3 != lVar30);
              sVar11 = sVar44 + sVar52 + sVar39 + sVar48 + sVar42 + sVar50 + sVar38 + sVar46 +
                       sVar43 + sVar51 + sVar40 + sVar47 + sVar41 + sVar49 + sVar11 + sVar45;
              if ((uVar13 & 0x7ff0) == uVar14) goto LAB_1400b66b9;
              uVar18 = uVar33;
              if ((uVar13 & 0xc) == 0) goto LAB_1400b6688;
            }
            uVar33 = (ulonglong)(uVar13 & 0x7ffc);
            sVar38 = 0;
            sVar40 = 0;
            sVar39 = 0;
            puVar31 = (ushort *)(lVar7 + uVar18 * 0x18 + 0x5a);
            lVar30 = uVar18 - uVar33;
            do {
              sVar11 = sVar11 + ((puVar31[-0x24] ^ 0xffff) >> 5 & 1);
              sVar38 = sVar38 + ((puVar31[-0x18] ^ 0xffff) >> 5 & 1);
              sVar40 = sVar40 + ((puVar31[-0xc] ^ 0xffff) >> 5 & 1);
              sVar39 = sVar39 + ((*puVar31 ^ 0xffff) >> 5 & 1);
              puVar31 = puVar31 + 0x30;
              lVar30 = lVar30 + 4;
            } while (lVar30 != 0);
            sVar11 = sVar39 + sVar38 + sVar40 + sVar11;
            if ((uVar13 & 0x7ffc) == uVar14) goto LAB_1400b66b9;
          }
LAB_1400b6688:
          lVar30 = uVar14 - uVar33;
          pbVar23 = (byte *)(lVar7 + uVar33 * 0x18 + 0x12);
          do {
            sVar11 = sVar11 + (ushort)((*pbVar23 & 0x20) == 0);
            pbVar23 = pbVar23 + 0x18;
            lVar30 = lVar30 + -1;
          } while (lVar30 != 0);
        }
LAB_1400b66b9:
        if ((*(byte *)(lVar7 + 0x12 + (ulonglong)uVar14 * 0x18) & 0x20) != 0) {
          sVar11 = (sVar28 - sVar11) + *(short *)(lVar6 + 0x38);
        }
      }
      iVar21 = param_7 + sVar11 + 1;
      iVar4 = (int)plVar5[0x13];
      lVar6 = (longlong)iVar4;
      if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar4 + 1;
        lVar7 = plVar5[0x12];
        *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x4f;
        *(int *)(lVar7 + 4 + lVar6 * 0x18) = iVar21;
        *(int *)(lVar7 + 8 + lVar6 * 0x18) = iVar32;
        *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
        *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0x4f,iVar21,iVar32,0);
      }
      iVar4 = (int)plVar5[0x13];
      if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
        lVar7 = (longlong)iVar4;
        *(int *)(plVar5 + 0x13) = iVar4 + 1;
        lVar6 = plVar5[0x12];
        *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0xf;
        *(int *)(lVar6 + 4 + lVar7 * 0x18) = iVar32;
        *(undefined1 (*) [16])(lVar6 + 8 + lVar7 * 0x18) = (undefined1  [16])0x0;
      }
      else {
        iVar4 = FUN_1400535b0((longlong)plVar5,0xf,iVar32,0,0);
      }
      if ((param_8 == 1) && (param_3 == (undefined8 *)*param_5)) {
        iVar21 = (int)plVar5[0x13];
        lVar6 = (longlong)iVar21;
        if (iVar21 < *(int *)((longlong)plVar5 + 0x9c)) {
          *(int *)(plVar5 + 0x13) = iVar21 + 1;
          lVar7 = plVar5[0x12];
          *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x35;
          *(int *)(lVar7 + 4 + lVar6 * 0x18) = param_7;
          *(uint *)(lVar7 + 8 + lVar6 * 0x18) = uVar3;
          *(int *)(lVar7 + 0xc + lVar6 * 0x18) = iVar32;
          *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar5,0x35,param_7,uVar3,iVar32);
        }
        if (0 < (longlong)(int)plVar5[0x13]) {
          *(undefined2 *)(plVar5[0x12] + -0x16 + (longlong)(int)plVar5[0x13] * 0x18) = 0x90;
        }
      }
      FUN_1400741f0(param_1,uVar19,param_2,param_3,100);
      iVar21 = (int)plVar5[0x13];
      lVar6 = (longlong)iVar21;
      if (iVar21 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar21 + 1;
        lVar7 = plVar5[0x12];
        *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x21;
        *(uint *)(lVar7 + 4 + lVar6 * 0x18) = uVar19;
        *(undefined4 *)(lVar7 + 8 + lVar6 * 0x18) = 0;
        *(int *)(lVar7 + 0xc + lVar6 * 0x18) = iVar32;
        *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0x21,uVar19,0,iVar32);
      }
      iVar21 = (int)plVar5[0x13];
      lVar6 = (longlong)iVar21;
      if (iVar21 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar21 + 1;
        lVar7 = plVar5[0x12];
        *(undefined8 *)(lVar7 + lVar6 * 0x18) = 0xb;
        *(uint *)(lVar7 + 8 + lVar6 * 0x18) = uVar3;
        *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
        *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar5,0xb,0,uVar3,0);
      }
      iVar21 = (int)plVar5[0x13];
      if (*(char *)(*plVar5 + 99) == '\0') {
        iVar15 = iVar21 + -1;
        if (-1 < iVar4) {
          iVar15 = iVar4;
        }
        lVar6 = plVar5[0x12];
        *(int *)(lVar6 + 8 + (longlong)(int)((iVar21 < 2 | 0xfffffffe) + iVar21) * 0x18) = iVar21;
        puVar12 = (undefined1 *)(lVar6 + (longlong)iVar15 * 0x18);
      }
      else {
        puVar12 = &DAT_14011eb68;
        DAT_14011eb70 = iVar21;
      }
      *(int *)(puVar12 + 8) = iVar21;
      if (iVar32 != 0) {
        bVar1 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar1 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar1 + 1;
          *(int *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200) = iVar32;
        }
      }
    }
    else {
      iVar32 = (int)uVar33;
      if (iVar32 == 1) {
        if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
          uVar14 = (int)param_1[7] + 1;
          uVar13 = uVar14;
          goto LAB_1400b5730;
        }
        bVar1 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar1;
        local_a0 = (ulonglong)*(uint *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200);
      }
      else if ((int)param_1[5] < iVar32) {
        uVar13 = (int)param_1[7] + 1;
        uVar14 = (int)param_1[7] + iVar32;
LAB_1400b5730:
        local_a0 = (ulonglong)uVar13;
        *(uint *)(param_1 + 7) = uVar14;
      }
      else {
        local_a0 = (ulonglong)*(uint *)((longlong)param_1 + 0x2c);
        *(uint *)((longlong)param_1 + 0x2c) = *(uint *)((longlong)param_1 + 0x2c) + iVar32;
        *(int *)(param_1 + 5) = (int)param_1[5] - iVar32;
      }
      if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
        local_a4 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = local_a4;
      }
      else {
        bVar1 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar1;
        local_a4 = *(int *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200);
      }
      uVar13 = *(uint *)(param_4 + 0x58);
      puVar24 = (undefined8 *)(ulonglong)uVar13;
      iVar4 = (int)plVar5[0x13];
      lVar6 = (longlong)iVar4;
      if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
        *(int *)(plVar5 + 0x13) = iVar4 + 1;
        lVar7 = plVar5[0x12];
        *(undefined4 *)(lVar7 + lVar6 * 0x18) = 100;
        *(uint *)(lVar7 + 4 + lVar6 * 0x18) = uVar19;
        *(uint *)(lVar7 + 8 + lVar6 * 0x18) = uVar13;
        *(int *)(lVar7 + 0xc + lVar6 * 0x18) = param_2;
        *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        puVar22 = (undefined8 *)(ulonglong)uVar19;
        FUN_1400535b0((longlong)plVar5,100,uVar19,uVar13,param_2);
      }
      plVar10 = (longlong *)param_1[2];
      piVar8 = FUN_140074710(param_1,param_4);
      if (piVar8 != (int *)0x0) {
        if (*(char *)(*plVar10 + 99) == '\0') {
          lVar6 = plVar10[0x12];
          lVar7 = plVar10[0x13];
          *(undefined1 *)(lVar6 + -0x17 + (longlong)(int)lVar7 * 0x18) = 0xf7;
          *(int **)(lVar6 + -8 + (longlong)(int)lVar7 * 0x18) = piVar8;
        }
        else if ((*(longlong *)(*plVar10 + 0x300) == 0) && (*piVar8 = *piVar8 + -1, *piVar8 == 0)) {
          lVar6 = *(longlong *)(piVar8 + 4);
          if (lVar6 == 0) {
LAB_1400b6a44:
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(piVar8);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(piVar8);
          }
          else if (*(longlong *)(lVar6 + 0x300) == 0) {
            if (*(int **)(lVar6 + 0x1f0) <= piVar8) goto LAB_1400b6a44;
            if (piVar8 < *(int **)(lVar6 + 0x1e0)) {
              if (piVar8 < *(int **)(lVar6 + 0x1e8)) goto LAB_1400b6a44;
              *(undefined8 *)piVar8 = *(undefined8 *)(lVar6 + 0x1c8);
              *(int **)(lVar6 + 0x1c8) = piVar8;
            }
            else {
              *(undefined8 *)piVar8 = *(undefined8 *)(lVar6 + 0x1d8);
              *(int **)(lVar6 + 0x1d8) = piVar8;
            }
          }
          else {
            FUN_14001cf80(lVar6,(ulonglong)piVar8);
          }
        }
      }
      if (0 < iVar32) {
        uVar18 = 0;
        do {
          uVar13 = param_6[uVar18];
          uVar2 = (ushort)uVar13;
          if ((-1 < (short)uVar2) && (lVar6 = *param_5, (*(uint *)(lVar6 + 0x30) & 0x20) != 0)) {
            uVar14 = uVar13 & 0x7fff;
            lVar7 = *(longlong *)(lVar6 + 8);
            if (uVar2 == 0) {
              uVar25 = 0;
            }
            else {
              if (uVar14 < 4) {
                uVar34 = 0;
                uVar25 = 0;
              }
              else {
                if (uVar14 < 0x10) {
                  uVar25 = 0;
                  uVar16 = 0;
                }
                else {
                  uVar34 = (ulonglong)(uVar13 & 0x7ff0);
                  sVar11 = 0;
                  sVar28 = 0;
                  sVar38 = 0;
                  sVar40 = 0;
                  sVar39 = 0;
                  sVar41 = 0;
                  sVar42 = 0;
                  sVar43 = 0;
                  lVar30 = 0;
                  sVar44 = 0;
                  sVar45 = 0;
                  sVar46 = 0;
                  sVar47 = 0;
                  sVar48 = 0;
                  sVar49 = 0;
                  sVar50 = 0;
                  sVar51 = 0;
                  do {
                    sVar44 = sVar44 + ((*(ushort *)(lVar7 + 0x12 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar45 = sVar45 + ((*(ushort *)(lVar7 + 0x2a + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar46 = sVar46 + ((*(ushort *)(lVar7 + 0x42 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar47 = sVar47 + ((*(ushort *)(lVar7 + 0x5a + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar48 = sVar48 + ((*(ushort *)(lVar7 + 0x72 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar49 = sVar49 + ((*(ushort *)(lVar7 + 0x8a + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar50 = sVar50 + ((*(ushort *)(lVar7 + 0xa2 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar51 = sVar51 + ((*(ushort *)(lVar7 + 0xba + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar11 = sVar11 + ((*(ushort *)(lVar7 + 0xd2 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar28 = sVar28 + ((*(ushort *)(lVar7 + 0xea + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar38 = sVar38 + ((*(ushort *)(lVar7 + 0x102 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar40 = sVar40 + ((*(ushort *)(lVar7 + 0x11a + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar39 = sVar39 + ((*(ushort *)(lVar7 + 0x132 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar41 = sVar41 + ((*(ushort *)(lVar7 + 0x14a + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar42 = sVar42 + ((*(ushort *)(lVar7 + 0x162 + lVar30) ^ 0xffff) >> 5 & 1);
                    sVar43 = sVar43 + ((*(ushort *)(lVar7 + 0x17a + lVar30) ^ 0xffff) >> 5 & 1);
                    lVar30 = lVar30 + 0x180;
                  } while ((ulonglong)(uVar14 * 8 & 0xffffff80) * 3 != lVar30);
                  uVar25 = sVar43 + sVar51 + sVar40 + sVar47 + sVar41 + sVar49 + sVar28 + sVar45 +
                           sVar42 + sVar50 + sVar38 + sVar46 + sVar39 + sVar48 + sVar11 + sVar44;
                  if ((uVar13 & 0x7ff0) == uVar14) goto LAB_1400b5b6b;
                  uVar16 = uVar34;
                  if ((uVar13 & 0xc) == 0) goto LAB_1400b5b39;
                }
                uVar34 = (ulonglong)(uVar13 & 0x7ffc);
                puVar31 = (ushort *)(lVar7 + uVar16 * 0x18 + 0x5a);
                lVar30 = uVar16 - uVar34;
                auVar36 = ZEXT216(uVar25);
                do {
                  auVar37._0_2_ = auVar36._0_2_ + ((puVar31[-0x24] ^ 0xffff) >> 5 & 1);
                  auVar37._2_2_ = auVar36._2_2_ + ((puVar31[-0x18] ^ 0xffff) >> 5 & 1);
                  auVar37._4_2_ = auVar36._4_2_ + ((puVar31[-0xc] ^ 0xffff) >> 5 & 1);
                  auVar37._6_2_ = auVar36._6_2_ + ((*puVar31 ^ 0xffff) >> 5 & 1);
                  auVar37._8_2_ = auVar36._8_2_;
                  auVar37._10_2_ = auVar36._10_2_;
                  auVar37._12_2_ = auVar36._12_2_;
                  auVar37._14_2_ = auVar36._14_2_;
                  puVar31 = puVar31 + 0x30;
                  lVar30 = lVar30 + 4;
                  auVar36 = auVar37;
                } while (lVar30 != 0);
                uVar25 = auVar37._6_2_ + auVar37._2_2_ + auVar37._4_2_ + auVar37._0_2_;
                if ((uVar13 & 0x7ffc) == uVar14) goto LAB_1400b5b6b;
              }
LAB_1400b5b39:
              lVar30 = uVar14 - uVar34;
              pbVar23 = (byte *)(lVar7 + uVar34 * 0x18 + 0x12);
              do {
                uVar25 = uVar25 + ((*pbVar23 & 0x20) == 0);
                pbVar23 = pbVar23 + 0x18;
                lVar30 = lVar30 + -1;
              } while (lVar30 != 0);
            }
LAB_1400b5b6b:
            if ((*(byte *)(lVar7 + 0x12 + (ulonglong)uVar14 * 0x18) & 0x20) == 0) {
              uVar2 = uVar25;
            }
            else {
              uVar2 = (uVar2 - uVar25) + *(short *)(lVar6 + 0x38);
            }
          }
          uVar13 = (int)(short)uVar2 + param_7 + 1;
          puVar22 = (undefined8 *)(ulonglong)uVar13;
          puVar24 = (undefined8 *)(uVar18 + local_a0);
          iVar4 = (int)plVar5[0x13];
          lVar6 = (longlong)iVar4;
          if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
            *(int *)(plVar5 + 0x13) = iVar4 + 1;
            lVar7 = plVar5[0x12];
            *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x4e;
            *(uint *)(lVar7 + 4 + lVar6 * 0x18) = uVar13;
            *(int *)(lVar7 + 8 + lVar6 * 0x18) = (int)puVar24;
            *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
            *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar5,0x4e,uVar13,(int)puVar24,0);
          }
          uVar18 = uVar18 + 1;
        } while (uVar18 != (uVar33 & 0xffffffff));
      }
      if ((param_8 == 1) && (param_3 == (undefined8 *)*param_5)) {
        uVar13 = *(uint *)(plVar5 + 0x13);
        uVar18 = (ulonglong)uVar13;
        if (0 < iVar32) {
          uVar14 = uVar13 + iVar32 + 1;
          uVar34 = 0;
          do {
            uVar13 = param_6[uVar34];
            sVar11 = (short)uVar13;
            if ((-1 < sVar11) && (lVar6 = *param_5, (*(uint *)(lVar6 + 0x30) & 0x20) != 0)) {
              uVar20 = uVar13 & 0x7fff;
              lVar7 = *(longlong *)(lVar6 + 8);
              if (sVar11 == 0) {
                sVar28 = 0;
              }
              else {
                if (uVar20 < 4) {
                  uVar16 = 0;
                  sVar28 = 0;
                }
                else {
                  if (uVar20 < 0x10) {
                    sVar28 = 0;
                    uVar27 = 0;
                  }
                  else {
                    uVar16 = (ulonglong)(uVar13 & 0x7ff0);
                    sVar28 = 0;
                    sVar38 = 0;
                    sVar40 = 0;
                    sVar39 = 0;
                    sVar41 = 0;
                    sVar42 = 0;
                    sVar43 = 0;
                    sVar44 = 0;
                    lVar30 = 0;
                    sVar45 = 0;
                    sVar46 = 0;
                    sVar47 = 0;
                    sVar48 = 0;
                    sVar49 = 0;
                    sVar50 = 0;
                    sVar51 = 0;
                    sVar52 = 0;
                    do {
                      sVar45 = sVar45 + ((*(ushort *)(lVar7 + 0x12 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar46 = sVar46 + ((*(ushort *)(lVar7 + 0x2a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar47 = sVar47 + ((*(ushort *)(lVar7 + 0x42 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar48 = sVar48 + ((*(ushort *)(lVar7 + 0x5a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar49 = sVar49 + ((*(ushort *)(lVar7 + 0x72 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar50 = sVar50 + ((*(ushort *)(lVar7 + 0x8a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar51 = sVar51 + ((*(ushort *)(lVar7 + 0xa2 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar52 = sVar52 + ((*(ushort *)(lVar7 + 0xba + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar28 = sVar28 + ((*(ushort *)(lVar7 + 0xd2 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar38 = sVar38 + ((*(ushort *)(lVar7 + 0xea + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar40 = sVar40 + ((*(ushort *)(lVar7 + 0x102 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar39 = sVar39 + ((*(ushort *)(lVar7 + 0x11a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar41 = sVar41 + ((*(ushort *)(lVar7 + 0x132 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar42 = sVar42 + ((*(ushort *)(lVar7 + 0x14a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar43 = sVar43 + ((*(ushort *)(lVar7 + 0x162 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar44 = sVar44 + ((*(ushort *)(lVar7 + 0x17a + lVar30) ^ 0xffff) >> 5 & 1);
                      lVar30 = lVar30 + 0x180;
                    } while ((ulonglong)(uVar20 * 8 & 0xffffff80) * 3 != lVar30);
                    sVar28 = sVar44 + sVar52 + sVar39 + sVar48 + sVar42 + sVar50 + sVar38 + sVar46 +
                             sVar43 + sVar51 + sVar40 + sVar47 + sVar41 + sVar49 + sVar28 + sVar45;
                    if ((uVar13 & 0x7ff0) == uVar20) goto LAB_1400b5ef9;
                    uVar27 = uVar16;
                    if ((uVar13 & 0xc) == 0) goto LAB_1400b5ec8;
                  }
                  uVar16 = (ulonglong)(uVar13 & 0x7ffc);
                  sVar38 = 0;
                  sVar40 = 0;
                  sVar39 = 0;
                  puVar31 = (ushort *)(lVar7 + uVar27 * 0x18 + 0x5a);
                  lVar30 = uVar27 - uVar16;
                  do {
                    sVar28 = sVar28 + ((puVar31[-0x24] ^ 0xffff) >> 5 & 1);
                    sVar38 = sVar38 + ((puVar31[-0x18] ^ 0xffff) >> 5 & 1);
                    sVar40 = sVar40 + ((puVar31[-0xc] ^ 0xffff) >> 5 & 1);
                    sVar39 = sVar39 + ((*puVar31 ^ 0xffff) >> 5 & 1);
                    puVar31 = puVar31 + 0x30;
                    lVar30 = lVar30 + 4;
                  } while (lVar30 != 0);
                  sVar28 = sVar39 + sVar38 + sVar40 + sVar28;
                  if ((uVar13 & 0x7ffc) == uVar20) goto LAB_1400b5ef9;
                }
LAB_1400b5ec8:
                lVar30 = uVar20 - uVar16;
                pbVar23 = (byte *)(lVar7 + uVar16 * 0x18 + 0x12);
                do {
                  sVar28 = sVar28 + (ushort)((*pbVar23 & 0x20) == 0);
                  pbVar23 = pbVar23 + 0x18;
                  lVar30 = lVar30 + -1;
                } while (lVar30 != 0);
              }
LAB_1400b5ef9:
              if ((*(byte *)(lVar7 + 0x12 + (ulonglong)uVar20 * 0x18) & 0x20) == 0) {
                sVar11 = sVar28;
              }
              else {
                sVar11 = (sVar11 - sVar28) + *(short *)(lVar6 + 0x38);
              }
            }
            uVar2 = *(ushort *)(*(longlong *)(param_4 + 8) + uVar34 * 2);
            uVar16 = (ulonglong)(short)uVar2;
            uVar25 = uVar2;
            if ((-1 < (longlong)uVar16) &&
               (lVar6 = *(longlong *)(param_4 + 0x18), (*(uint *)(lVar6 + 0x30) & 0x20) != 0)) {
              lVar7 = *(longlong *)(lVar6 + 8);
              uVar13 = (uint)(short)uVar2;
              if (uVar2 == 0) {
                uVar16 = 0;
                uVar25 = 0;
              }
              else {
                if (uVar2 < 4) {
                  uVar26 = 0;
                  uVar25 = 0;
                }
                else {
                  if (uVar2 < 0x10) {
                    uVar25 = 0;
                    uVar27 = 0;
                  }
                  else {
                    uVar26 = (ulonglong)(uVar13 & 0x7ff0);
                    sVar28 = 0;
                    sVar38 = 0;
                    sVar40 = 0;
                    sVar39 = 0;
                    sVar41 = 0;
                    sVar42 = 0;
                    sVar43 = 0;
                    sVar44 = 0;
                    lVar30 = 0;
                    sVar45 = 0;
                    sVar46 = 0;
                    sVar47 = 0;
                    sVar48 = 0;
                    sVar49 = 0;
                    sVar50 = 0;
                    sVar51 = 0;
                    sVar52 = 0;
                    do {
                      sVar45 = sVar45 + ((*(ushort *)(lVar7 + 0x12 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar46 = sVar46 + ((*(ushort *)(lVar7 + 0x2a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar47 = sVar47 + ((*(ushort *)(lVar7 + 0x42 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar48 = sVar48 + ((*(ushort *)(lVar7 + 0x5a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar49 = sVar49 + ((*(ushort *)(lVar7 + 0x72 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar50 = sVar50 + ((*(ushort *)(lVar7 + 0x8a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar51 = sVar51 + ((*(ushort *)(lVar7 + 0xa2 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar52 = sVar52 + ((*(ushort *)(lVar7 + 0xba + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar28 = sVar28 + ((*(ushort *)(lVar7 + 0xd2 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar38 = sVar38 + ((*(ushort *)(lVar7 + 0xea + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar40 = sVar40 + ((*(ushort *)(lVar7 + 0x102 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar39 = sVar39 + ((*(ushort *)(lVar7 + 0x11a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar41 = sVar41 + ((*(ushort *)(lVar7 + 0x132 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar42 = sVar42 + ((*(ushort *)(lVar7 + 0x14a + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar43 = sVar43 + ((*(ushort *)(lVar7 + 0x162 + lVar30) ^ 0xffff) >> 5 & 1);
                      sVar44 = sVar44 + ((*(ushort *)(lVar7 + 0x17a + lVar30) ^ 0xffff) >> 5 & 1);
                      lVar30 = lVar30 + 0x180;
                    } while ((ulonglong)((short)uVar2 * 8 & 0x3ff80) * 3 != lVar30);
                    uVar25 = sVar44 + sVar52 + sVar39 + sVar48 + sVar42 + sVar50 + sVar38 + sVar46 +
                             sVar43 + sVar51 + sVar40 + sVar47 + sVar41 + sVar49 + sVar28 + sVar45;
                    if ((uVar13 & 0x7ff0) == uVar13) goto LAB_1400b61f0;
                    uVar27 = uVar26;
                    if ((uVar16 & 0xc) == 0) goto LAB_1400b61af;
                  }
                  uVar26 = (ulonglong)(uVar13 & 0x7ffc);
                  sVar28 = 0;
                  sVar38 = 0;
                  sVar40 = 0;
                  puVar31 = (ushort *)(lVar7 + uVar27 * 0x18 + 0x5a);
                  lVar30 = uVar27 - uVar26;
                  do {
                    uVar25 = uVar25 + ((puVar31[-0x24] ^ 0xffff) >> 5 & 1);
                    sVar28 = sVar28 + ((puVar31[-0x18] ^ 0xffff) >> 5 & 1);
                    sVar38 = sVar38 + ((puVar31[-0xc] ^ 0xffff) >> 5 & 1);
                    sVar40 = sVar40 + ((*puVar31 ^ 0xffff) >> 5 & 1);
                    puVar31 = puVar31 + 0x30;
                    lVar30 = lVar30 + 4;
                  } while (lVar30 != 0);
                  uVar25 = sVar40 + sVar28 + sVar38 + uVar25;
                  if ((uVar13 & 0x7ffc) == uVar13) goto LAB_1400b61f0;
                }
LAB_1400b61af:
                lVar30 = uVar16 - uVar26;
                pbVar23 = (byte *)(lVar7 + uVar26 * 0x18 + 0x12);
                do {
                  uVar25 = uVar25 + ((*pbVar23 & 0x20) == 0);
                  pbVar23 = pbVar23 + 0x18;
                  lVar30 = lVar30 + -1;
                } while (lVar30 != 0);
              }
LAB_1400b61f0:
              if ((*(byte *)(lVar7 + 0x12 + uVar16 * 0x18) & 0x20) != 0) {
                uVar25 = (uVar2 - uVar25) + *(short *)(lVar6 + 0x38);
              }
            }
            uVar13 = (int)sVar11 + param_7 + 1;
            puVar22 = (undefined8 *)(ulonglong)uVar13;
            iVar4 = (int)(short)uVar25 + param_7 + 1;
            if (uVar2 == *(ushort *)((longlong)param_3 + 0x34)) {
              iVar4 = param_7;
            }
            iVar21 = (int)uVar18;
            if (iVar21 < *(int *)((longlong)plVar5 + 0x9c)) {
              *(int *)(plVar5 + 0x13) = iVar21 + 1;
              lVar6 = plVar5[0x12];
              lVar7 = (longlong)iVar21;
              *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x34;
              *(uint *)(lVar6 + 4 + lVar7 * 0x18) = uVar13;
              puVar22 = (undefined8 *)(ulonglong)uVar14;
              *(uint *)(lVar6 + 8 + lVar7 * 0x18) = uVar14;
              *(int *)(lVar6 + 0xc + lVar7 * 0x18) = iVar4;
              *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
              puVar24 = param_3;
            }
            else {
              puVar24 = (undefined8 *)(ulonglong)uVar14;
              FUN_1400535b0((longlong)plVar5,0x34,uVar13,uVar14,iVar4);
            }
            uVar13 = *(uint *)(plVar5 + 0x13);
            uVar18 = (ulonglong)(int)uVar13;
            if (0 < (longlong)uVar18) {
              *(undefined2 *)(plVar5[0x12] + -0x16 + uVar18 * 0x18) = 0x10;
            }
            uVar34 = uVar34 + 1;
          } while (uVar34 != (uVar33 & 0xffffffff));
        }
        if ((int)uVar13 < *(int *)((longlong)plVar5 + 0x9c)) {
          *(uint *)(plVar5 + 0x13) = uVar13 + 1;
          lVar6 = plVar5[0x12];
          lVar7 = (longlong)(int)uVar13;
          *(undefined8 *)(lVar6 + lVar7 * 0x18) = 0xb;
          *(uint *)(lVar6 + 8 + lVar7 * 0x18) = uVar3;
          *(undefined4 *)(lVar6 + 0xc + lVar7 * 0x18) = 0;
          *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
        }
        else {
          puVar22 = (undefined8 *)0x0;
          puVar24 = (undefined8 *)(ulonglong)uVar3;
          FUN_1400535b0((longlong)plVar5,0xb,0,uVar3,0);
        }
      }
      plVar10 = (longlong *)FUN_1400aaca0(*param_1,param_4,puVar22,puVar24);
      FUN_140073cc0(plVar5,0x5f,(int)local_a0,iVar32,local_a4,plVar10,iVar32);
      iVar4 = (int)plVar5[0x13];
      if (iVar4 < *(int *)((longlong)plVar5 + 0x9c)) {
        lVar7 = (longlong)iVar4;
        *(int *)(plVar5 + 0x13) = iVar4 + 1;
        lVar6 = plVar5[0x12];
        *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x1f;
        *(uint *)(lVar6 + 4 + lVar7 * 0x18) = uVar19;
        *(uint *)(lVar6 + 8 + lVar7 * 0x18) = uVar3;
        *(int *)(lVar6 + 0xc + lVar7 * 0x18) = local_a4;
        *(undefined8 *)(lVar6 + 0x10 + lVar7 * 0x18) = 0;
      }
      else {
        iVar4 = FUN_1400535b0((longlong)plVar5,0x1f,uVar19,uVar3,local_a4);
      }
      if (*(char *)(*plVar5 + 99) == '\0') {
        lVar6 = plVar5[0x12];
        *(undefined1 *)(lVar6 + 1 + (longlong)iVar4 * 0x18) = 0xfd;
        *(undefined4 *)(lVar6 + 0x10 + (longlong)iVar4 * 0x18) = 0;
      }
      if (local_a4 != 0) {
        bVar1 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar1 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar1 + 1;
          *(int *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200) = local_a4;
        }
      }
      if (iVar32 == 1) {
        if ((int)local_a0 != 0) {
          bVar1 = *(byte *)((longlong)param_1 + 0x1f);
          if ((ulonglong)bVar1 < 8) {
            *(byte *)((longlong)param_1 + 0x1f) = bVar1 + 1;
            *(int *)((longlong)param_1 + (ulonglong)bVar1 * 4 + 200) = (int)local_a0;
          }
        }
      }
      else if ((int)param_1[5] < iVar32) {
        *(int *)(param_1 + 5) = iVar32;
        *(int *)((longlong)param_1 + 0x2c) = (int)local_a0;
      }
    }
  }
  bVar1 = *(byte *)((longlong)param_5 + 0x2c);
  if (bVar1 == 0) {
    if ((((*(byte *)(*param_1 + 0x32) & 8) != 0) || (param_1[0x14] != 0)) ||
       ((char)param_1[4] != '\0')) {
      if (0 < param_8) {
        puVar9 = (ulonglong *)param_1[0x14];
        if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
          puVar9 = param_1;
        }
        *(undefined1 *)((longlong)puVar9 + 0x21) = 1;
      }
      goto LAB_1400b5531;
    }
    plVar10 = (longlong *)param_1[2];
    if (plVar10 == (longlong *)0x0) {
      if ((*(byte *)(*param_1 + 0x5c) & 8) == 0) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar10 = FUN_1400119b0((longlong *)param_1);
      puVar9 = (ulonglong *)param_1[0x14];
    }
    else {
      puVar9 = (ulonglong *)0x0;
    }
    if (puVar9 != (ulonglong *)0x0) {
      param_1 = puVar9;
    }
    *(undefined1 *)((longlong)param_1 + 0x21) = 1;
    FUN_140073cc0(plVar10,0x45,0x313,2,0,(longlong *)0x0,0xffffffff);
    if (0 < (longlong)(int)plVar10[0x13]) {
      *(undefined2 *)(plVar10[0x12] + -0x16 + (longlong)(int)plVar10[0x13] * 0x18) = 4;
    }
  }
  else {
LAB_1400b5531:
    iVar32 = (int)plVar5[0x13];
    lVar6 = (longlong)iVar32;
    if (iVar32 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar32 + 1;
      lVar7 = plVar5[0x12];
      *(undefined4 *)(lVar7 + lVar6 * 0x18) = 0x9c;
      *(uint *)(lVar7 + 4 + lVar6 * 0x18) = (uint)bVar1;
      *(int *)(lVar7 + 8 + lVar6 * 0x18) = param_8;
      *(undefined4 *)(lVar7 + 0xc + lVar6 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar6 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x9c,(uint)bVar1,param_8,0);
    }
  }
  plVar10 = (longlong *)plVar5[3];
  iVar17 = -iVar17;
  if (*(int *)((longlong)plVar10 + 0x44) + (int)plVar10[9] < 0) {
    FUN_14007fcb0(plVar10,(longlong)plVar5,iVar17);
    iVar32 = (int)plVar5[0x13];
    if (*(int *)((longlong)plVar5 + 0x9c) <= iVar32) goto LAB_1400b5644;
  }
  else {
    iVar32 = (int)plVar5[0x13];
    *(int *)(plVar10[10] + (longlong)iVar17 * 4) = iVar32;
    if (*(int *)((longlong)plVar5 + 0x9c) <= iVar32) {
LAB_1400b5644:
      FUN_1400535b0((longlong)plVar5,0x78,uVar19,0,0);
      return;
    }
  }
  *(int *)(plVar5 + 0x13) = iVar32 + 1;
  lVar6 = plVar5[0x12];
  lVar7 = (longlong)iVar32;
  *(undefined4 *)(lVar6 + lVar7 * 0x18) = 0x78;
  *(uint *)(lVar6 + 4 + lVar7 * 0x18) = uVar19;
  *(undefined1 (*) [16])(lVar6 + 8 + lVar7 * 0x18) = (undefined1  [16])0x0;
  return;
}

