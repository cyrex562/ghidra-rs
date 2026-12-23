
void fkLookupParent(long *param_1,undefined4 param_2,long param_3,long param_4,long *param_5,
                   uint *param_6,int param_7,int param_8,int param_9)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  undefined4 uVar10;
  byte bVar11;
  ushort uVar12;
  int iVar13;
  int iVar14;
  int *piVar15;
  undefined8 uVar16;
  char cVar17;
  int iVar18;
  uint uVar19;
  ulong uVar20;
  long *plVar21;
  int iVar22;
  undefined4 *puVar23;
  long lVar24;
  undefined8 *puVar25;
  long lVar26;
  ulong uVar27;
  ulong uVar28;
  long lVar29;
  long lVar30;
  long lVar31;
  ulong uVar32;
  ushort *puVar33;
  ushort *puVar34;
  ulong uVar35;
  ulong uVar36;
  long *plVar37;
  long lVar38;
  uint uVar39;
  short sVar40;
  short sVar41;
  short sVar42;
  short sVar43;
  short sVar44;
  short sVar46;
  short sVar47;
  undefined8 uVar45;
  short sVar48;
  short sVar49;
  short sVar52;
  uint5 uVar50;
  ushort uVar53;
  short sVar54;
  ushort uVar55;
  undefined8 uVar51;
  short sVar56;
  short sVar57;
  short sVar59;
  short sVar60;
  undefined8 uVar58;
  short sVar61;
  int local_94;
  uint local_68;
  
  plVar37 = (long *)param_1[2];
  if (plVar37 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar37 = (long *)sqlite3VdbeCreate(param_1);
  }
  iVar8 = *(int *)((long)param_1 + 0x44);
  iVar9 = *(int *)((long)param_1 + 0x34);
  *(int *)((long)param_1 + 0x44) = iVar8 + -1;
  if (param_8 < 0) {
    iVar13 = (int)plVar37[0x13];
    bVar11 = *(byte *)((long)param_5 + 0x2c);
    if (iVar13 < *(int *)((long)plVar37 + 0x9c)) {
      puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar13 * 0x18);
      *(int *)(plVar37 + 0x13) = iVar13 + 1;
      *puVar23 = 0x30;
      puVar23[1] = (uint)bVar11;
      puVar23[2] = iVar8 + -1;
      puVar23[3] = 0;
      *(undefined8 *)(puVar23 + 4) = 0;
    }
    else {
      growOp3(plVar37,0x30,bVar11,iVar8 + -1,0);
    }
  }
  uVar39 = *(uint *)(param_5 + 5);
  if (0 < (int)uVar39) {
    lVar38 = 0;
    do {
      uVar39 = param_6[lVar38];
      uVar20 = (ulong)uVar39;
      uVar55 = (ushort)uVar39;
      uVar53 = uVar55;
      if (((uVar39 >> 0xf & 1) == 0) &&
         (lVar24 = *param_5, (*(uint *)(lVar24 + 0x30) >> 5 & 1) != 0)) {
        lVar26 = *(long *)(lVar24 + 8);
        uVar27 = uVar20 & 0x7fff;
        if ((uVar39 & 0xffff) == 0) {
          uVar53 = 0;
        }
        else {
          if ((uint)uVar27 < 5) {
            lVar29 = 0;
            uVar53 = 0;
          }
          else {
            if ((uint)uVar27 < 0x11) {
              lVar29 = 0;
              uVar53 = 0;
            }
            else {
              uVar16 = 0;
              uVar45 = 0;
              uVar51 = 0;
              uVar58 = 0;
              puVar33 = (ushort *)(lVar26 + 0x8e);
              uVar32 = uVar20 & 0x7fff;
              uVar28 = 0x10;
              if ((uVar39 & 0xf) != 0) {
                uVar28 = uVar20 & 0xf;
              }
              lVar29 = uVar27 - uVar28;
              do {
                uVar32 = uVar32 - 0x10;
                uVar53 = *puVar33;
                puVar2 = puVar33 + 8;
                puVar34 = puVar33 + 0x10;
                puVar3 = puVar33 + 0x18;
                puVar1 = puVar33 + 0x20;
                puVar4 = puVar33 + 0x28;
                puVar5 = puVar33 + 0x30;
                puVar6 = puVar33 + 0x38;
                sVar40 = (ushort)(~(byte)(puVar33[-0x40] >> 5) & 1) + (short)uVar16;
                sVar41 = (ushort)(~((byte)puVar33[-0x38] >> 5) & 1) + (short)((ulong)uVar16 >> 0x10)
                ;
                sVar42 = (ushort)(~((byte)puVar33[-0x30] >> 5) & 1) + (short)((ulong)uVar16 >> 0x20)
                ;
                sVar43 = (ushort)(~(byte)(puVar33[-0x28] >> 5) & 1) + (short)((ulong)uVar16 >> 0x30)
                ;
                uVar16 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                sVar44 = (ushort)(~(byte)(puVar33[-0x20] >> 5) & 1) + (short)uVar45;
                sVar46 = (ushort)(~((byte)puVar33[-0x18] >> 5) & 1) + (short)((ulong)uVar45 >> 0x10)
                ;
                sVar47 = (ushort)(~((byte)puVar33[-0x10] >> 5) & 1) + (short)((ulong)uVar45 >> 0x20)
                ;
                sVar48 = (ushort)(~((byte)puVar33[-8] >> 5) & 1) + (short)((ulong)uVar45 >> 0x30);
                uVar45 = CONCAT26(sVar48,CONCAT24(sVar47,CONCAT22(sVar46,sVar44)));
                puVar33 = puVar33 + 0x80;
                sVar49 = (ushort)(~(byte)(uVar53 >> 5) & 1) + (short)uVar51;
                sVar52 = (ushort)(~((byte)*puVar2 >> 5) & 1) + (short)((ulong)uVar51 >> 0x10);
                sVar54 = (ushort)(~((byte)*puVar34 >> 5) & 1) + (short)((ulong)uVar51 >> 0x20);
                sVar56 = (ushort)(~((byte)*puVar3 >> 5) & 1) + (short)((ulong)uVar51 >> 0x30);
                uVar51 = CONCAT26(sVar56,CONCAT24(sVar54,CONCAT22(sVar52,sVar49)));
                sVar57 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar58;
                sVar59 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar58 >> 0x10);
                sVar60 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar58 >> 0x20);
                sVar61 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar58 >> 0x30);
                uVar58 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar57)));
              } while (uVar28 != uVar32);
              uVar53 = sVar49 + sVar40 + sVar52 + sVar41 + sVar54 + sVar42 + sVar56 + sVar43 +
                       sVar57 + sVar44 + sVar59 + sVar46 + sVar60 + sVar47 + sVar61 + sVar48;
              if (uVar28 < 5) goto LAB_010dae20;
            }
            uVar32 = (ulong)uVar53;
            uVar28 = 4;
            if ((uVar39 & 3) != 0) {
              uVar28 = uVar20 & 3;
            }
            lVar30 = lVar29 * 0x10;
            lVar31 = uVar28 + lVar29;
            lVar29 = uVar27 - uVar28;
            lVar31 = lVar31 - uVar27;
            puVar33 = (ushort *)(lVar26 + lVar30 + 0x2e);
            do {
              puVar1 = puVar33 + -0x10;
              puVar34 = puVar33 + -8;
              lVar31 = lVar31 + 4;
              puVar2 = puVar33 + 8;
              uVar53 = *puVar33;
              puVar33 = puVar33 + 0x20;
              uVar50 = CONCAT14(~(byte)(uVar53 >> 5),
                                (uint)(CONCAT12(~(byte)(*puVar34 >> 5),
                                                (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                       0x1ffffffff;
              sVar40 = (short)uVar50 + (short)uVar32;
              sVar41 = (short)(uVar50 >> 0x10) + (short)(uVar32 >> 0x10);
              sVar42 = (ushort)(byte)(uVar50 >> 0x20) + (short)(uVar32 >> 0x20);
              sVar43 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar32 >> 0x30);
              uVar32 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
            } while (lVar31 != 0);
            uVar53 = sVar40 + sVar41 + sVar42 + sVar43;
          }
LAB_010dae20:
          lVar30 = uVar27 - lVar29;
          puVar33 = (ushort *)(lVar26 + lVar29 * 0x10 + 0xe);
          do {
            lVar30 = lVar30 + -1;
            uVar53 = ((*puVar33 >> 5 ^ 0xffff) & 1) + uVar53;
            puVar33 = puVar33 + 8;
          } while (lVar30 != 0);
        }
        if ((*(ushort *)(lVar26 + uVar27 * 0x10 + 0xe) >> 5 & 1) != 0) {
          uVar53 = (uVar55 - uVar53) + *(short *)(lVar24 + 0x38);
        }
      }
      iVar14 = (int)plVar37[0x13];
      iVar13 = param_7 + 1 + (int)(short)uVar53;
      if (iVar14 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar14 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar14 + 1;
        *puVar23 = 0x32;
        puVar23[1] = iVar13;
        puVar23[2] = iVar8 + -1;
        puVar23[3] = 0;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x32,iVar13,iVar8 + -1,0);
      }
      uVar39 = *(uint *)(param_5 + 5);
      lVar38 = lVar38 + 1;
    } while (lVar38 < (int)uVar39);
  }
  iVar9 = iVar9 + -1;
  if (param_9 == 0) {
    if (param_4 == 0) {
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar13 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar13;
      }
      else {
        bVar11 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar11;
        iVar13 = *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200);
      }
      uVar39 = *param_6;
      uVar20 = (ulong)uVar39;
      uVar55 = (ushort)uVar39;
      uVar53 = uVar55;
      if (((uVar39 >> 0xf & 1) == 0) &&
         (lVar38 = *param_5, (*(uint *)(lVar38 + 0x30) >> 5 & 1) != 0)) {
        lVar24 = *(long *)(lVar38 + 8);
        uVar27 = uVar20 & 0x7fff;
        if ((uVar39 & 0xffff) == 0) {
          uVar53 = 0;
        }
        else {
          if ((uint)uVar27 < 5) {
            lVar26 = 0;
            uVar53 = 0;
          }
          else {
            if ((uint)uVar27 < 0x11) {
              lVar26 = 0;
              uVar53 = 0;
            }
            else {
              uVar16 = 0;
              uVar45 = 0;
              sVar40 = 0;
              sVar41 = 0;
              sVar42 = 0;
              sVar43 = 0;
              sVar44 = 0;
              sVar46 = 0;
              sVar47 = 0;
              sVar48 = 0;
              puVar33 = (ushort *)(lVar24 + 0x8e);
              uVar28 = 0x10;
              if ((uVar39 & 0xf) != 0) {
                uVar28 = uVar20 & 0xf;
              }
              uVar32 = uVar20 & 0x7fff;
              lVar26 = uVar27 - uVar28;
              do {
                uVar32 = uVar32 - 0x10;
                uVar53 = *puVar33;
                puVar2 = puVar33 + 8;
                puVar34 = puVar33 + 0x10;
                puVar3 = puVar33 + 0x18;
                puVar1 = puVar33 + 0x20;
                puVar4 = puVar33 + 0x28;
                puVar5 = puVar33 + 0x30;
                puVar6 = puVar33 + 0x38;
                sVar49 = (ushort)(~(byte)(puVar33[-0x40] >> 5) & 1) + (short)uVar16;
                sVar52 = (ushort)(~((byte)puVar33[-0x38] >> 5) & 1) + (short)((ulong)uVar16 >> 0x10)
                ;
                sVar54 = (ushort)(~((byte)puVar33[-0x30] >> 5) & 1) + (short)((ulong)uVar16 >> 0x20)
                ;
                sVar56 = (ushort)(~(byte)(puVar33[-0x28] >> 5) & 1) + (short)((ulong)uVar16 >> 0x30)
                ;
                uVar16 = CONCAT26(sVar56,CONCAT24(sVar54,CONCAT22(sVar52,sVar49)));
                sVar57 = (ushort)(~(byte)(puVar33[-0x20] >> 5) & 1) + (short)uVar45;
                sVar59 = (ushort)(~((byte)puVar33[-0x18] >> 5) & 1) + (short)((ulong)uVar45 >> 0x10)
                ;
                sVar60 = (ushort)(~((byte)puVar33[-0x10] >> 5) & 1) + (short)((ulong)uVar45 >> 0x20)
                ;
                sVar61 = (ushort)(~((byte)puVar33[-8] >> 5) & 1) + (short)((ulong)uVar45 >> 0x30);
                uVar45 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar57)));
                puVar33 = puVar33 + 0x80;
                sVar40 = (ushort)(~(byte)(uVar53 >> 5) & 1) + sVar40;
                sVar41 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + sVar41;
                sVar42 = (ushort)(~(byte)(*puVar34 >> 5) & 1) + sVar42;
                sVar43 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + sVar43;
                sVar44 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + sVar44;
                sVar46 = (ushort)(~((byte)*puVar4 >> 5) & 1) + sVar46;
                sVar47 = (ushort)(~((byte)*puVar5 >> 5) & 1) + sVar47;
                sVar48 = (ushort)(~((byte)*puVar6 >> 5) & 1) + sVar48;
              } while (uVar28 != uVar32);
              uVar53 = sVar40 + sVar49 + sVar41 + sVar52 + sVar42 + sVar54 + sVar43 + sVar56 +
                       sVar44 + sVar57 + sVar46 + sVar59 + sVar47 + sVar60 + sVar48 + sVar61;
              if (uVar28 < 5) goto LAB_010dbbc0;
            }
            uVar32 = (ulong)uVar53;
            uVar28 = 4;
            if ((uVar39 & 3) != 0) {
              uVar28 = uVar20 & 3;
            }
            lVar29 = lVar26 * 0x10;
            lVar30 = uVar28 + lVar26;
            lVar26 = uVar27 - uVar28;
            lVar30 = lVar30 - uVar27;
            puVar33 = (ushort *)(lVar24 + lVar29 + 0x2e);
            do {
              puVar1 = puVar33 + -0x10;
              puVar34 = puVar33 + -8;
              lVar30 = lVar30 + 4;
              puVar2 = puVar33 + 8;
              uVar53 = *puVar33;
              puVar33 = puVar33 + 0x20;
              sVar40 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar32;
              sVar41 = (ushort)(~(byte)(*puVar34 >> 5) & 1) + (short)(uVar32 >> 0x10);
              sVar42 = (ushort)(~(byte)(uVar53 >> 5) & 1) + (short)(uVar32 >> 0x20);
              sVar43 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar32 >> 0x30);
              uVar32 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
            } while (lVar30 != 0);
            uVar53 = sVar40 + sVar41 + sVar42 + sVar43;
          }
LAB_010dbbc0:
          lVar29 = uVar27 - lVar26;
          puVar33 = (ushort *)(lVar24 + lVar26 * 0x10 + 0xe);
          do {
            lVar29 = lVar29 + -1;
            uVar53 = ((*puVar33 >> 5 ^ 0xffff) & 1) + uVar53;
            puVar33 = puVar33 + 8;
          } while (lVar29 != 0);
        }
        if ((*(ushort *)(lVar24 + uVar27 * 0x10 + 0xe) >> 5 & 1) != 0) {
          uVar53 = (uVar55 - uVar53) + *(short *)(lVar38 + 0x38);
        }
      }
      iVar18 = (int)plVar37[0x13];
      iVar14 = param_7 + (short)uVar53 + 1;
      if (iVar18 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar18 + 1;
        *puVar23 = 0x4f;
        puVar23[1] = iVar14;
        puVar23[2] = iVar13;
        puVar23[3] = 0;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x4f,iVar14,iVar13,0);
      }
      iVar14 = (int)plVar37[0x13];
      if (iVar14 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar14 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar14 + 1;
        *puVar23 = 0xf;
        puVar23[1] = iVar13;
        *(undefined8 *)(puVar23 + 2) = 0;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        iVar14 = growOp3(plVar37,0xf,iVar13,0,0);
      }
      if ((param_8 == 1) && (param_3 == *param_5)) {
        iVar18 = (int)plVar37[0x13];
        if (iVar18 < *(int *)((long)plVar37 + 0x9c)) {
          puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar18 * 0x18);
          *(int *)(plVar37 + 0x13) = iVar18 + 1;
          *puVar23 = 0x35;
          puVar23[1] = param_7;
          puVar23[2] = iVar8 + -1;
          puVar23[3] = iVar13;
          *(undefined8 *)(puVar23 + 4) = 0;
        }
        else {
          growOp3(plVar37,0x35,param_7,iVar8 + -1,iVar13);
        }
        if (0 < (int)*(uint *)(plVar37 + 0x13)) {
          *(undefined2 *)(plVar37[0x12] + (ulong)*(uint *)(plVar37 + 0x13) * 0x18 + -0x16) = 0x90;
        }
      }
      sqlite3OpenTable(param_1,iVar9,param_2,param_3,100);
      iVar18 = (int)plVar37[0x13];
      if (iVar18 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar18 + 1;
        *puVar23 = 0x21;
        puVar23[1] = iVar9;
        puVar23[2] = 0;
        puVar23[3] = iVar13;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        growOp3(plVar37,0x21,iVar9,0,iVar13);
      }
      iVar18 = (int)plVar37[0x13];
      if (iVar18 < *(int *)((long)plVar37 + 0x9c)) {
        puVar25 = (undefined8 *)(plVar37[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar18 + 1;
        *puVar25 = 0xb;
        *(int *)(puVar25 + 1) = iVar8 + -1;
        *(undefined4 *)((long)puVar25 + 0xc) = 0;
        puVar25[2] = 0;
      }
      else {
        growOp3(plVar37,0xb,0,iVar8 + -1,0);
      }
      iVar18 = (int)plVar37[0x13];
      if (*(char *)(*plVar37 + 99) == '\0') {
        iVar22 = -2;
        if (iVar18 < 2) {
          iVar22 = -1;
        }
        lVar38 = plVar37[0x12];
        iVar7 = iVar18 + -1;
        if (-1 < iVar14) {
          iVar7 = iVar14;
        }
        *(int *)(lVar38 + (long)(iVar22 + iVar18) * 0x18 + 8) = iVar18;
        *(int *)(lVar38 + (long)iVar7 * 0x18 + 8) = iVar18;
        iVar18 = DAT_0111a8a0;
      }
      DAT_0111a8a0 = iVar18;
      if (iVar13 != 0) {
        bVar11 = *(byte *)((long)param_1 + 0x1f);
        if (bVar11 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar11 + 1;
          *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200) = iVar13;
        }
      }
    }
    else {
      if (uVar39 == 1) {
        if (*(char *)((long)param_1 + 0x1f) == '\0') {
          local_68 = (int)param_1[7] + 1;
          *(uint *)(param_1 + 7) = local_68;
          cVar17 = *(char *)((long)param_1 + 0x1f);
          goto joined_r0x010db148;
        }
        bVar11 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar11;
        local_68 = *(uint *)((long)param_1 + (ulong)bVar11 * 4 + 200);
        cVar17 = *(char *)((long)param_1 + 0x1f);
        if (cVar17 != '\0') goto LAB_010daf84;
LAB_010db074:
        local_94 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = local_94;
      }
      else {
        if ((int)param_1[5] < (int)uVar39) {
          local_68 = (int)param_1[7] + 1;
          *(uint *)(param_1 + 7) = (int)param_1[7] + uVar39;
          cVar17 = *(char *)((long)param_1 + 0x1f);
        }
        else {
          local_68 = *(uint *)((long)param_1 + 0x2c);
          *(uint *)(param_1 + 5) = (int)param_1[5] - uVar39;
          *(uint *)((long)param_1 + 0x2c) = local_68 + uVar39;
          cVar17 = *(char *)((long)param_1 + 0x1f);
        }
joined_r0x010db148:
        if (cVar17 == '\0') goto LAB_010db074;
LAB_010daf84:
        *(byte *)((long)param_1 + 0x1f) = cVar17 - 1U;
        local_94 = *(int *)((long)param_1 + (ulong)(byte)(cVar17 - 1U) * 4 + 200);
      }
      iVar13 = (int)plVar37[0x13];
      uVar10 = *(undefined4 *)(param_4 + 0x58);
      if (iVar13 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar13 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar13 + 1;
        *puVar23 = 100;
        puVar23[1] = iVar9;
        puVar23[2] = uVar10;
        puVar23[3] = param_2;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        growOp3(plVar37,100,iVar9,uVar10,param_2);
      }
      plVar21 = (long *)param_1[2];
      piVar15 = (int *)sqlite3KeyInfoOfIndex(param_1,param_4);
      if (piVar15 != (int *)0x0) {
        if (*(char *)(*plVar21 + 99) == '\0') {
          lVar38 = plVar21[0x12] + (long)(int)plVar21[0x13] * 0x18;
          *(undefined1 *)(lVar38 + -0x17) = 0xf7;
          *(int **)(lVar38 + -8) = piVar15;
        }
        else if ((*(long *)(*plVar21 + 0x2f8) == 0) &&
                (iVar13 = *piVar15, *piVar15 = iVar13 + -1, iVar13 + -1 == 0)) {
          lVar38 = *(long *)(piVar15 + 4);
          if (lVar38 == 0) {
LAB_010dbf04:
            if (sqlite3Config != 0) {
              iVar13 = (*DAT_01118580)();
              sqlite3Stat = sqlite3Stat - iVar13;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(piVar15);
          }
          else if (*(long *)(lVar38 + 0x2f8) == 0) {
            if (*(int **)(lVar38 + 0x1e8) <= piVar15) goto LAB_010dbf04;
            if (piVar15 < *(int **)(lVar38 + 0x1d8)) {
              if (piVar15 < *(int **)(lVar38 + 0x1e0)) goto LAB_010dbf04;
              uVar16 = *(undefined8 *)(lVar38 + 0x1c0);
              *(int **)(lVar38 + 0x1c0) = piVar15;
              *(undefined8 *)piVar15 = uVar16;
            }
            else {
              uVar16 = *(undefined8 *)(lVar38 + 0x1d0);
              *(int **)(lVar38 + 0x1d0) = piVar15;
              *(undefined8 *)piVar15 = uVar16;
            }
          }
          else {
            measureAllocationSize(lVar38,piVar15);
          }
        }
      }
      if (0 < (int)uVar39) {
        uVar20 = 0;
        do {
          uVar19 = param_6[uVar20];
          uVar27 = (ulong)uVar19;
          uVar55 = (ushort)uVar19;
          uVar53 = uVar55;
          if (((uVar19 >> 0xf & 1) == 0) &&
             (lVar38 = *param_5, (*(uint *)(lVar38 + 0x30) >> 5 & 1) != 0)) {
            lVar24 = *(long *)(lVar38 + 8);
            uVar28 = uVar27 & 0x7fff;
            if ((uVar19 & 0xffff) == 0) {
              uVar53 = 0;
            }
            else {
              if ((uint)uVar28 < 5) {
                lVar26 = 0;
                uVar53 = 0;
              }
              else {
                if ((uint)uVar28 < 0x11) {
                  lVar26 = 0;
                  uVar53 = 0;
                }
                else {
                  uVar16 = 0;
                  uVar45 = 0;
                  uVar51 = 0;
                  uVar58 = 0;
                  puVar33 = (ushort *)(lVar24 + 0x8e);
                  uVar36 = uVar27 & 0x7fff;
                  uVar32 = 0x10;
                  if ((uVar19 & 0xf) != 0) {
                    uVar32 = uVar27 & 0xf;
                  }
                  lVar26 = uVar28 - uVar32;
                  do {
                    uVar36 = uVar36 - 0x10;
                    uVar53 = *puVar33;
                    puVar2 = puVar33 + 8;
                    puVar34 = puVar33 + 0x10;
                    puVar3 = puVar33 + 0x18;
                    puVar1 = puVar33 + 0x20;
                    puVar4 = puVar33 + 0x28;
                    puVar5 = puVar33 + 0x30;
                    puVar6 = puVar33 + 0x38;
                    sVar40 = (ushort)(~(byte)(puVar33[-0x40] >> 5) & 1) + (short)uVar16;
                    sVar41 = (ushort)(~((byte)puVar33[-0x38] >> 5) & 1) +
                             (short)((ulong)uVar16 >> 0x10);
                    sVar42 = (ushort)(~((byte)puVar33[-0x30] >> 5) & 1) +
                             (short)((ulong)uVar16 >> 0x20);
                    sVar43 = (ushort)(~(byte)(puVar33[-0x28] >> 5) & 1) +
                             (short)((ulong)uVar16 >> 0x30);
                    uVar16 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                    sVar44 = (ushort)(~(byte)(puVar33[-0x20] >> 5) & 1) + (short)uVar45;
                    sVar46 = (ushort)(~((byte)puVar33[-0x18] >> 5) & 1) +
                             (short)((ulong)uVar45 >> 0x10);
                    sVar47 = (ushort)(~((byte)puVar33[-0x10] >> 5) & 1) +
                             (short)((ulong)uVar45 >> 0x20);
                    sVar48 = (ushort)(~((byte)puVar33[-8] >> 5) & 1) +
                             (short)((ulong)uVar45 >> 0x30);
                    uVar45 = CONCAT26(sVar48,CONCAT24(sVar47,CONCAT22(sVar46,sVar44)));
                    puVar33 = puVar33 + 0x80;
                    sVar49 = (ushort)(~(byte)(uVar53 >> 5) & 1) + (short)uVar51;
                    sVar52 = (ushort)(~((byte)*puVar2 >> 5) & 1) + (short)((ulong)uVar51 >> 0x10);
                    sVar54 = (ushort)(~((byte)*puVar34 >> 5) & 1) + (short)((ulong)uVar51 >> 0x20);
                    sVar56 = (ushort)(~((byte)*puVar3 >> 5) & 1) + (short)((ulong)uVar51 >> 0x30);
                    uVar51 = CONCAT26(sVar56,CONCAT24(sVar54,CONCAT22(sVar52,sVar49)));
                    sVar57 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar58;
                    sVar59 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar58 >> 0x10);
                    sVar60 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar58 >> 0x20);
                    sVar61 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar58 >> 0x30);
                    uVar58 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar57)));
                  } while (uVar32 != uVar36);
                  uVar53 = sVar49 + sVar40 + sVar52 + sVar41 + sVar54 + sVar42 + sVar56 + sVar43 +
                           sVar57 + sVar44 + sVar59 + sVar46 + sVar60 + sVar47 + sVar61 + sVar48;
                  if (uVar32 < 5) goto LAB_010db35c;
                }
                uVar36 = (ulong)uVar53;
                uVar32 = 4;
                if ((uVar19 & 3) != 0) {
                  uVar32 = uVar27 & 3;
                }
                lVar29 = lVar26 * 0x10;
                lVar30 = uVar32 + lVar26;
                lVar26 = uVar28 - uVar32;
                lVar30 = lVar30 - uVar28;
                puVar33 = (ushort *)(lVar24 + lVar29 + 0x2e);
                do {
                  puVar1 = puVar33 + -0x10;
                  puVar34 = puVar33 + -8;
                  lVar30 = lVar30 + 4;
                  puVar2 = puVar33 + 8;
                  uVar53 = *puVar33;
                  puVar33 = puVar33 + 0x20;
                  uVar50 = CONCAT14(~(byte)(uVar53 >> 5),
                                    (uint)(CONCAT12(~(byte)(*puVar34 >> 5),
                                                    (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff))
                           & 0x1ffffffff;
                  sVar40 = (short)uVar50 + (short)uVar36;
                  sVar41 = (short)(uVar50 >> 0x10) + (short)(uVar36 >> 0x10);
                  sVar42 = (ushort)(byte)(uVar50 >> 0x20) + (short)(uVar36 >> 0x20);
                  sVar43 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar36 >> 0x30);
                  uVar36 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                } while (lVar30 != 0);
                uVar53 = sVar40 + sVar41 + sVar42 + sVar43;
              }
LAB_010db35c:
              lVar29 = uVar28 - lVar26;
              puVar33 = (ushort *)(lVar24 + lVar26 * 0x10 + 0xe);
              do {
                lVar29 = lVar29 + -1;
                uVar53 = ((*puVar33 >> 5 ^ 0xffff) & 1) + uVar53;
                puVar33 = puVar33 + 8;
              } while (lVar29 != 0);
            }
            if ((*(ushort *)(lVar24 + uVar28 * 0x10 + 0xe) >> 5 & 1) != 0) {
              uVar53 = (uVar55 - uVar53) + *(short *)(lVar38 + 0x38);
            }
          }
          iVar14 = (int)plVar37[0x13];
          iVar13 = param_7 + 1 + (int)(short)uVar53;
          if (iVar14 < *(int *)((long)plVar37 + 0x9c)) {
            puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar14 * 0x18);
            *(int *)(plVar37 + 0x13) = iVar14 + 1;
            *puVar23 = 0x4e;
            puVar23[1] = iVar13;
            puVar23[2] = (int)uVar20 + local_68;
            puVar23[3] = 0;
            *(undefined8 *)(puVar23 + 4) = 0;
          }
          else {
            growOp3(plVar37,0x4e,iVar13,uVar20 + local_68,0);
          }
          uVar20 = uVar20 + 1;
        } while (uVar20 != uVar39);
      }
      if ((param_8 == 1) && (param_3 == *param_5)) {
        uVar19 = *(uint *)(plVar37 + 0x13);
        uVar20 = (ulong)uVar19;
        if (0 < (int)uVar39) {
          iVar13 = uVar39 + uVar19;
          uVar27 = 0;
          do {
            uVar19 = param_6[uVar27];
            uVar28 = (ulong)uVar19;
            uVar55 = (ushort)uVar19;
            uVar53 = uVar55;
            if (((uVar19 >> 0xf & 1) == 0) &&
               (lVar38 = *param_5, (*(uint *)(lVar38 + 0x30) >> 5 & 1) != 0)) {
              lVar24 = *(long *)(lVar38 + 8);
              uVar32 = uVar28 & 0x7fff;
              if ((uVar19 & 0xffff) == 0) {
                uVar53 = 0;
              }
              else {
                if ((uint)uVar32 < 5) {
                  lVar26 = 0;
                  uVar53 = 0;
                }
                else {
                  if ((uint)uVar32 < 0x11) {
                    lVar26 = 0;
                    uVar53 = 0;
                  }
                  else {
                    uVar16 = 0;
                    uVar45 = 0;
                    uVar51 = 0;
                    uVar58 = 0;
                    puVar33 = (ushort *)(lVar24 + 0x8e);
                    uVar35 = uVar28 & 0x7fff;
                    uVar36 = 0x10;
                    if ((uVar19 & 0xf) != 0) {
                      uVar36 = uVar28 & 0xf;
                    }
                    lVar26 = uVar32 - uVar36;
                    do {
                      uVar35 = uVar35 - 0x10;
                      uVar53 = *puVar33;
                      puVar2 = puVar33 + 8;
                      puVar34 = puVar33 + 0x10;
                      puVar3 = puVar33 + 0x18;
                      puVar1 = puVar33 + 0x20;
                      puVar4 = puVar33 + 0x28;
                      puVar5 = puVar33 + 0x30;
                      puVar6 = puVar33 + 0x38;
                      sVar40 = (ushort)(~(byte)(puVar33[-0x40] >> 5) & 1) + (short)uVar16;
                      sVar41 = (ushort)(~((byte)puVar33[-0x38] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x10);
                      sVar42 = (ushort)(~((byte)puVar33[-0x30] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x20);
                      sVar43 = (ushort)(~(byte)(puVar33[-0x28] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x30);
                      uVar16 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                      sVar44 = (ushort)(~(byte)(puVar33[-0x20] >> 5) & 1) + (short)uVar45;
                      sVar46 = (ushort)(~((byte)puVar33[-0x18] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x10);
                      sVar47 = (ushort)(~((byte)puVar33[-0x10] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x20);
                      sVar48 = (ushort)(~((byte)puVar33[-8] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x30);
                      uVar45 = CONCAT26(sVar48,CONCAT24(sVar47,CONCAT22(sVar46,sVar44)));
                      puVar33 = puVar33 + 0x80;
                      sVar49 = (ushort)(~(byte)(uVar53 >> 5) & 1) + (short)uVar51;
                      sVar52 = (ushort)(~((byte)*puVar2 >> 5) & 1) + (short)((ulong)uVar51 >> 0x10);
                      sVar54 = (ushort)(~((byte)*puVar34 >> 5) & 1) + (short)((ulong)uVar51 >> 0x20)
                      ;
                      sVar56 = (ushort)(~((byte)*puVar3 >> 5) & 1) + (short)((ulong)uVar51 >> 0x30);
                      uVar51 = CONCAT26(sVar56,CONCAT24(sVar54,CONCAT22(sVar52,sVar49)));
                      sVar57 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar58;
                      sVar59 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar58 >> 0x10);
                      sVar60 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar58 >> 0x20);
                      sVar61 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar58 >> 0x30);
                      uVar58 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar57)));
                    } while (uVar36 != uVar35);
                    uVar53 = sVar49 + sVar40 + sVar52 + sVar41 + sVar54 + sVar42 + sVar56 + sVar43 +
                             sVar57 + sVar44 + sVar59 + sVar46 + sVar60 + sVar47 + sVar61 + sVar48;
                    if (uVar36 < 5) goto LAB_010db5c0;
                  }
                  uVar35 = (ulong)uVar53;
                  uVar36 = 4;
                  if ((uVar19 & 3) != 0) {
                    uVar36 = uVar28 & 3;
                  }
                  lVar29 = lVar26 * 0x10;
                  lVar30 = uVar36 + lVar26;
                  lVar26 = uVar32 - uVar36;
                  lVar30 = lVar30 - uVar32;
                  puVar33 = (ushort *)(lVar24 + lVar29 + 0x2e);
                  do {
                    puVar1 = puVar33 + -0x10;
                    puVar34 = puVar33 + -8;
                    lVar30 = lVar30 + 4;
                    puVar2 = puVar33 + 8;
                    uVar53 = *puVar33;
                    puVar33 = puVar33 + 0x20;
                    uVar50 = CONCAT14(~(byte)(uVar53 >> 5),
                                      (uint)(CONCAT12(~(byte)(*puVar34 >> 5),
                                                      (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff
                                            )) & 0x1ffffffff;
                    sVar40 = (short)uVar50 + (short)uVar35;
                    sVar41 = (short)(uVar50 >> 0x10) + (short)(uVar35 >> 0x10);
                    sVar42 = (ushort)(byte)(uVar50 >> 0x20) + (short)(uVar35 >> 0x20);
                    sVar43 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar35 >> 0x30);
                    uVar35 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                  } while (lVar30 != 0);
                  uVar53 = sVar40 + sVar41 + sVar42 + sVar43;
                }
LAB_010db5c0:
                lVar29 = uVar32 - lVar26;
                puVar33 = (ushort *)(lVar24 + lVar26 * 0x10 + 0xe);
                do {
                  lVar29 = lVar29 + -1;
                  uVar53 = ((*puVar33 >> 5 ^ 0xffff) & 1) + uVar53;
                  puVar33 = puVar33 + 8;
                } while (lVar29 != 0);
              }
              if ((*(ushort *)(lVar24 + uVar32 * 0x10 + 0xe) >> 5 & 1) != 0) {
                uVar53 = (uVar55 - uVar53) + *(short *)(lVar38 + 0x38);
              }
            }
            uVar12 = *(ushort *)(*(long *)(param_4 + 8) + uVar27 * 2);
            uVar28 = (ulong)(short)uVar12;
            uVar55 = uVar12;
            if ((-1 < (long)uVar28) &&
               (lVar38 = *(long *)(param_4 + 0x18), (*(uint *)(lVar38 + 0x30) >> 5 & 1) != 0)) {
              lVar24 = *(long *)(lVar38 + 8);
              if (uVar12 == 0) {
                uVar28 = 0;
                uVar55 = 0;
              }
              else {
                if (uVar12 < 5) {
                  lVar26 = 0;
                  uVar55 = 0;
                }
                else {
                  if (uVar12 < 0x11) {
                    lVar26 = 0;
                    uVar55 = 0;
                  }
                  else {
                    uVar16 = 0;
                    uVar45 = 0;
                    uVar51 = 0;
                    uVar58 = 0;
                    puVar33 = (ushort *)(lVar24 + 0x8e);
                    uVar32 = 0x10;
                    if ((uVar12 & 0xf) != 0) {
                      uVar32 = uVar28 & 0xf;
                    }
                    lVar26 = uVar28 - uVar32;
                    uVar36 = uVar28;
                    do {
                      uVar36 = uVar36 - 0x10;
                      uVar55 = *puVar33;
                      puVar2 = puVar33 + 8;
                      puVar34 = puVar33 + 0x10;
                      puVar3 = puVar33 + 0x18;
                      puVar1 = puVar33 + 0x20;
                      puVar4 = puVar33 + 0x28;
                      puVar5 = puVar33 + 0x30;
                      puVar6 = puVar33 + 0x38;
                      sVar40 = (ushort)(~(byte)(puVar33[-0x40] >> 5) & 1) + (short)uVar16;
                      sVar41 = (ushort)(~((byte)puVar33[-0x38] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x10);
                      sVar42 = (ushort)(~((byte)puVar33[-0x30] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x20);
                      sVar43 = (ushort)(~(byte)(puVar33[-0x28] >> 5) & 1) +
                               (short)((ulong)uVar16 >> 0x30);
                      uVar16 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                      sVar44 = (ushort)(~(byte)(puVar33[-0x20] >> 5) & 1) + (short)uVar45;
                      sVar46 = (ushort)(~((byte)puVar33[-0x18] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x10);
                      sVar47 = (ushort)(~((byte)puVar33[-0x10] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x20);
                      sVar48 = (ushort)(~((byte)puVar33[-8] >> 5) & 1) +
                               (short)((ulong)uVar45 >> 0x30);
                      uVar45 = CONCAT26(sVar48,CONCAT24(sVar47,CONCAT22(sVar46,sVar44)));
                      puVar33 = puVar33 + 0x80;
                      sVar49 = (ushort)(~(byte)(uVar55 >> 5) & 1) + (short)uVar51;
                      sVar52 = (ushort)(~((byte)*puVar2 >> 5) & 1) + (short)((ulong)uVar51 >> 0x10);
                      sVar54 = (ushort)(~((byte)*puVar34 >> 5) & 1) + (short)((ulong)uVar51 >> 0x20)
                      ;
                      sVar56 = (ushort)(~((byte)*puVar3 >> 5) & 1) + (short)((ulong)uVar51 >> 0x30);
                      uVar51 = CONCAT26(sVar56,CONCAT24(sVar54,CONCAT22(sVar52,sVar49)));
                      sVar57 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar58;
                      sVar59 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar58 >> 0x10);
                      sVar60 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar58 >> 0x20);
                      sVar61 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar58 >> 0x30);
                      uVar58 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar57)));
                    } while (uVar32 != uVar36);
                    uVar55 = sVar49 + sVar40 + sVar52 + sVar41 + sVar54 + sVar42 + sVar56 + sVar43 +
                             sVar57 + sVar44 + sVar59 + sVar46 + sVar60 + sVar47 + sVar61 + sVar48;
                    if (uVar32 < 5) goto LAB_010db79c;
                  }
                  uVar36 = (ulong)uVar55;
                  uVar32 = 4;
                  if ((uVar12 & 3) != 0) {
                    uVar32 = uVar28 & 3;
                  }
                  lVar29 = lVar26 * 0x10;
                  lVar30 = uVar32 + lVar26;
                  lVar26 = uVar28 - uVar32;
                  lVar30 = lVar30 - uVar28;
                  puVar33 = (ushort *)(lVar24 + lVar29 + 0x2e);
                  do {
                    puVar1 = puVar33 + -0x10;
                    puVar34 = puVar33 + -8;
                    lVar30 = lVar30 + 4;
                    puVar2 = puVar33 + 8;
                    uVar55 = *puVar33;
                    puVar33 = puVar33 + 0x20;
                    uVar50 = CONCAT14(~(byte)(uVar55 >> 5),
                                      (uint)(CONCAT12(~(byte)(*puVar34 >> 5),
                                                      (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff
                                            )) & 0x1ffffffff;
                    sVar40 = (short)uVar50 + (short)uVar36;
                    sVar41 = (short)(uVar50 >> 0x10) + (short)(uVar36 >> 0x10);
                    sVar42 = (ushort)(byte)(uVar50 >> 0x20) + (short)(uVar36 >> 0x20);
                    sVar43 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar36 >> 0x30);
                    uVar36 = CONCAT26(sVar43,CONCAT24(sVar42,CONCAT22(sVar41,sVar40)));
                  } while (lVar30 != 0);
                  uVar55 = sVar40 + sVar41 + sVar42 + sVar43;
                }
LAB_010db79c:
                lVar29 = uVar28 - lVar26;
                puVar33 = (ushort *)(lVar24 + lVar26 * 0x10 + 0xe);
                do {
                  lVar29 = lVar29 + -1;
                  uVar55 = ((*puVar33 >> 5 ^ 0xffff) & 1) + uVar55;
                  puVar33 = puVar33 + 8;
                } while (lVar29 != 0);
              }
              if ((*(ushort *)(lVar24 + uVar28 * 0x10 + 0xe) >> 5 & 1) != 0) {
                uVar55 = (uVar12 - uVar55) + *(short *)(lVar38 + 0x38);
              }
            }
            iVar14 = param_7;
            if (uVar12 != *(ushort *)(param_3 + 0x34)) {
              iVar14 = param_7 + 1 + (int)(short)uVar55;
            }
            iVar18 = (int)uVar20;
            if (iVar18 < *(int *)((long)plVar37 + 0x9c)) {
              puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar18 * 0x18);
              *(int *)(plVar37 + 0x13) = iVar18 + 1;
              *puVar23 = 0x34;
              puVar23[1] = param_7 + 1 + (int)(short)uVar53;
              puVar23[2] = iVar13 + 1;
              puVar23[3] = iVar14;
              *(undefined8 *)(puVar23 + 4) = 0;
            }
            else {
              growOp3(plVar37,0x34);
            }
            uVar19 = *(uint *)(plVar37 + 0x13);
            uVar20 = (ulong)uVar19;
            if (0 < (int)uVar19) {
              *(undefined2 *)(plVar37[0x12] + uVar20 * 0x18 + -0x16) = 0x10;
            }
            uVar27 = uVar27 + 1;
          } while (uVar27 != uVar39);
        }
        if ((int)uVar19 < *(int *)((long)plVar37 + 0x9c)) {
          puVar25 = (undefined8 *)(plVar37[0x12] + (long)(int)uVar19 * 0x18);
          *(uint *)(plVar37 + 0x13) = uVar19 + 1;
          *puVar25 = 0xb;
          *(int *)(puVar25 + 1) = iVar8 + -1;
          *(undefined4 *)((long)puVar25 + 0xc) = 0;
          puVar25[2] = 0;
        }
        else {
          growOp3(plVar37,0xb,0,iVar8 + -1,0);
        }
      }
      uVar16 = sqlite3IndexAffinityStr(*param_1,param_4);
      sqlite3VdbeAddOp4(plVar37,0x5f,local_68,uVar39,local_94,uVar16,uVar39);
      iVar13 = (int)plVar37[0x13];
      if (iVar13 < *(int *)((long)plVar37 + 0x9c)) {
        puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar13 * 0x18);
        *(int *)(plVar37 + 0x13) = iVar13 + 1;
        *puVar23 = 0x1f;
        puVar23[1] = iVar9;
        puVar23[2] = iVar8 + -1;
        puVar23[3] = local_94;
        *(undefined8 *)(puVar23 + 4) = 0;
      }
      else {
        iVar13 = growOp3(plVar37,0x1f,iVar9,iVar8 + -1,local_94);
      }
      if (*(char *)(*plVar37 + 99) == '\0') {
        lVar38 = plVar37[0x12] + (long)iVar13 * 0x18;
        *(undefined1 *)(lVar38 + 1) = 0xfd;
        *(undefined4 *)(lVar38 + 0x10) = 0;
      }
      if (local_94 != 0) {
        bVar11 = *(byte *)((long)param_1 + 0x1f);
        if (bVar11 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar11 + 1;
          *(int *)((long)param_1 + (ulong)bVar11 * 4 + 200) = local_94;
        }
      }
      if (uVar39 == 1) {
        if (local_68 != 0) {
          bVar11 = *(byte *)((long)param_1 + 0x1f);
          if (bVar11 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar11 + 1;
            *(uint *)((long)param_1 + (ulong)bVar11 * 4 + 200) = local_68;
          }
        }
      }
      else if ((int)param_1[5] < (int)uVar39) {
        *(uint *)(param_1 + 5) = uVar39;
        *(uint *)((long)param_1 + 0x2c) = local_68;
      }
    }
  }
  bVar11 = *(byte *)((long)param_5 + 0x2c);
  if (bVar11 == 0) {
    if ((((*(byte *)(*param_1 + 0x32) >> 3 & 1) == 0) && (param_1[0x14] == 0)) &&
       ((char)param_1[4] == '\0')) {
      lVar38 = param_1[2];
      if (lVar38 == 0) {
        if ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        lVar38 = sqlite3VdbeCreate(param_1);
        plVar21 = (long *)param_1[0x14];
      }
      else {
        plVar21 = (long *)0x0;
      }
      if (plVar21 != (long *)0x0) {
        param_1 = plVar21;
      }
      *(undefined1 *)((long)param_1 + 0x21) = 1;
      sqlite3VdbeAddOp4(lVar38,0x45,0x313,2,0,0,0xffffffff);
      if (0 < (int)*(uint *)(lVar38 + 0x98)) {
        *(undefined2 *)(*(long *)(lVar38 + 0x90) + (ulong)*(uint *)(lVar38 + 0x98) * 0x18 + -0x16) =
             4;
      }
      goto LAB_010daf30;
    }
    if (0 < param_8) {
      if ((long *)param_1[0x14] != (long *)0x0) {
        param_1 = (long *)param_1[0x14];
      }
      *(undefined1 *)((long)param_1 + 0x21) = 1;
    }
  }
  iVar13 = (int)plVar37[0x13];
  if (iVar13 < *(int *)((long)plVar37 + 0x9c)) {
    puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar13 * 0x18);
    *(int *)(plVar37 + 0x13) = iVar13 + 1;
    *puVar23 = 0x9c;
    puVar23[1] = (uint)bVar11;
    puVar23[2] = param_8;
    puVar23[3] = 0;
    *(undefined8 *)(puVar23 + 4) = 0;
  }
  else {
    growOp3(plVar37,0x9c,bVar11,param_8,0);
  }
LAB_010daf30:
  lVar38 = plVar37[3];
  if (*(int *)(lVar38 + 0x44) + *(int *)(lVar38 + 0x48) < 0) {
    resizeResolveLabel(lVar38,plVar37);
    iVar13 = (int)plVar37[0x13];
  }
  else {
    iVar13 = (int)plVar37[0x13];
    *(int *)(*(long *)(lVar38 + 0x50) + (long)-iVar8 * 4) = iVar13;
  }
  if (iVar13 < *(int *)((long)plVar37 + 0x9c)) {
    puVar23 = (undefined4 *)(plVar37[0x12] + (long)iVar13 * 0x18);
    *(int *)(plVar37 + 0x13) = iVar13 + 1;
    *puVar23 = 0x78;
    puVar23[1] = iVar9;
    *(undefined8 *)(puVar23 + 2) = 0;
    *(undefined8 *)(puVar23 + 4) = 0;
    return;
  }
  growOp3(plVar37,0x78,iVar9,0,0);
  return;
}

