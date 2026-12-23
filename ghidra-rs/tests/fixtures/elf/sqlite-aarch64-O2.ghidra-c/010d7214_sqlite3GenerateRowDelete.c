
void sqlite3GenerateRowDelete
               (long *param_1,undefined8 *param_2,long param_3,int param_4,undefined4 param_5,
               undefined4 param_6,short param_7,uint param_8,byte param_9,byte param_10,int param_11
               )

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  uint *puVar7;
  ulong uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  byte bVar12;
  uint uVar13;
  bool bVar14;
  bool bVar15;
  int iVar16;
  uint uVar17;
  int iVar18;
  long *plVar19;
  undefined1 uVar20;
  undefined1 *puVar21;
  long lVar22;
  long lVar23;
  byte *pbVar24;
  undefined4 *puVar25;
  long lVar26;
  long lVar27;
  ushort *puVar28;
  ulong uVar29;
  ushort *puVar30;
  byte *pbVar31;
  byte *pbVar32;
  long *plVar33;
  uint uVar34;
  ulong uVar35;
  short sVar36;
  short sVar38;
  short sVar39;
  undefined8 uVar37;
  short sVar40;
  short sVar41;
  short sVar43;
  short sVar44;
  undefined8 uVar42;
  short sVar45;
  short sVar46;
  uint5 uVar47;
  short sVar49;
  short sVar50;
  ushort uVar51;
  undefined8 uVar48;
  short sVar52;
  short sVar53;
  short sVar55;
  short sVar56;
  undefined8 uVar54;
  short sVar57;
  
  iVar10 = *(int *)((long)param_1 + 0x44);
  *(int *)((long)param_1 + 0x44) = iVar10 + -1;
  plVar33 = (long *)param_1[2];
  uVar20 = 0x21;
  if ((*(byte *)(param_2 + 6) & 0x80) != 0) {
    uVar20 = 0x1e;
  }
  if (param_10 == 0) {
    iVar16 = (int)plVar33[0x13];
    if (iVar16 < *(int *)((long)plVar33 + 0x9c)) {
      puVar21 = (undefined1 *)(plVar33[0x12] + (long)iVar16 * 0x18);
      *(int *)(plVar33 + 0x13) = iVar16 + 1;
      *puVar21 = uVar20;
      *(int *)(puVar21 + 4) = param_4;
      *(int *)(puVar21 + 8) = iVar10 + -1;
      *(undefined2 *)(puVar21 + 2) = 0;
      *(undefined4 *)(puVar21 + 0xc) = param_6;
      *(undefined8 *)(puVar21 + 0x10) = 0;
      puVar21[1] = 0;
    }
    else {
      iVar16 = growOp3(plVar33,uVar20,param_4,iVar10 + -1,param_6);
    }
    if (*(char *)(*plVar33 + 99) == '\0') {
      lVar22 = plVar33[0x12] + (long)iVar16 * 0x18;
      *(undefined1 *)(lVar22 + 1) = 0xfd;
      *(int *)(lVar22 + 0x10) = (int)param_7;
    }
  }
  if (((*(byte *)(*param_1 + 0x31) >> 6 & 1) != 0) && (*(char *)((long)param_2 + 0x3f) == '\0')) {
    lVar22 = param_2[0xc];
    pbVar24 = (byte *)*param_2;
    puVar7 = (uint *)(lVar22 + 0x50);
    if (*(long *)(lVar22 + 0x60) == 0) {
      uVar34 = *(uint *)(lVar22 + 0x54);
    }
    else {
      bVar12 = *pbVar24;
      if (bVar12 == 0) {
        uVar34 = 0;
      }
      else {
        uVar34 = 0;
        pbVar31 = pbVar24;
        do {
          pbVar31 = pbVar31 + 1;
          uVar35 = (ulong)bVar12;
          bVar12 = *pbVar31;
          uVar34 = (uVar34 + (byte)sqlite3UpperToLower[uVar35]) * -0x61c8864f;
        } while (bVar12 != 0);
      }
      uVar17 = *puVar7;
      uVar13 = 0;
      if (uVar17 != 0) {
        uVar13 = uVar34 / uVar17;
      }
      puVar7 = (uint *)(*(long *)(lVar22 + 0x60) + (ulong)(uVar34 - uVar13 * uVar17) * 0x10);
      uVar34 = *puVar7;
    }
    if (uVar34 != 0) {
      puVar21 = (undefined1 *)(puVar7 + 2);
LAB_010d7c60:
      puVar21 = *(undefined1 **)puVar21;
      uVar34 = uVar34 - 1;
      pbVar31 = *(byte **)((long)puVar21 + 0x18);
      pbVar32 = pbVar24;
      do {
        bVar12 = *pbVar31;
        if (bVar12 == *pbVar32) {
          if (bVar12 == 0) goto LAB_010d7850;
        }
        else if (sqlite3UpperToLower[bVar12] != sqlite3UpperToLower[*pbVar32]) goto LAB_010d7ca4;
        pbVar31 = pbVar31 + 1;
        pbVar32 = pbVar32 + 1;
      } while( true );
    }
    puVar21 = findElementWithHash_nullElement;
    goto LAB_010d7850;
  }
  if (param_3 == 0) goto LAB_010d7888;
LAB_010d7340:
  uVar34 = 0;
  lVar22 = param_3;
  do {
    if ((*(char *)(lVar22 + 0x10) == '\x7f') && ((*(byte *)(lVar22 + 0x11) & 3) != 0)) {
      if (*(char *)(lVar22 + 0x12) == '\0') {
        plVar19 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar19 = (long *)param_1[0x14];
        }
        for (plVar19 = (long *)plVar19[0x2e]; plVar19 != (long *)0x0; plVar19 = (long *)plVar19[1])
        {
          if ((*plVar19 == lVar22) && (*(uint *)(plVar19 + 3) == (uint)param_9)) goto LAB_010d73c8;
        }
        plVar19 = (long *)codeRowTrigger(param_1,lVar22,param_2,param_9);
        if (plVar19 != (long *)0x0) {
LAB_010d73c8:
          uVar34 = *(uint *)((long)plVar19 + 0x1c) | uVar34;
        }
      }
      else {
        uVar34 = 0xffffffff;
      }
    }
    lVar22 = *(long *)(lVar22 + 0x40);
  } while (lVar22 != 0);
  bVar14 = false;
LAB_010d73dc:
  uVar17 = sqlite3FkOldmask(param_1,param_2);
  iVar18 = (int)plVar33[0x13];
  iVar9 = *(int *)((long)plVar33 + 0x9c);
  iVar11 = (int)param_1[7];
  iVar16 = iVar11 + 1;
  *(int *)(param_1 + 7) = iVar16 + *(short *)((long)param_2 + 0x36);
  if (iVar18 < iVar9) {
    puVar25 = (undefined4 *)(plVar33[0x12] + (long)iVar18 * 0x18);
    *(int *)(plVar33 + 0x13) = iVar18 + 1;
    *puVar25 = 0x4e;
    puVar25[1] = param_6;
    puVar25[2] = iVar16;
    puVar25[3] = 0;
    *(undefined8 *)(puVar25 + 4) = 0;
  }
  else {
    growOp3(plVar33,0x4e,param_6,iVar11 + 1,0);
  }
  sVar36 = *(short *)((long)param_2 + 0x36);
  if (0 < sVar36) {
    lVar22 = 0;
    uVar35 = 0;
    do {
      if (((uVar17 | uVar34) == 0xffffffff) ||
         ((uVar35 < 0x20 && (((uVar17 | uVar34) >> (ulong)((uint)uVar35 & 0x1f) & 1) != 0)))) {
        uVar51 = (ushort)uVar35;
        if ((*(byte *)(param_2 + 6) >> 5 & 1) != 0) {
          lVar23 = param_2[1];
          if ((uint)uVar35 == 0) {
            uVar51 = 0;
          }
          else {
            if (uVar35 < 5) {
              lVar26 = 0;
              uVar51 = 0;
            }
            else {
              if (uVar35 < 0x11) {
                lVar26 = 0;
                uVar51 = 0;
              }
              else {
                uVar37 = 0;
                uVar42 = 0;
                uVar48 = 0;
                uVar54 = 0;
                puVar28 = (ushort *)(lVar23 + 0x8e);
                uVar8 = 0x10;
                if ((uVar35 & 0xf) != 0) {
                  uVar8 = uVar35 & 0xf;
                }
                lVar26 = uVar35 - uVar8;
                uVar29 = uVar35;
                do {
                  uVar29 = uVar29 - 0x10;
                  uVar51 = *puVar28;
                  puVar2 = puVar28 + 8;
                  puVar30 = puVar28 + 0x10;
                  puVar3 = puVar28 + 0x18;
                  puVar1 = puVar28 + 0x20;
                  puVar4 = puVar28 + 0x28;
                  puVar5 = puVar28 + 0x30;
                  puVar6 = puVar28 + 0x38;
                  sVar36 = (ushort)(~(byte)(puVar28[-0x40] >> 5) & 1) + (short)uVar37;
                  sVar38 = (ushort)(~((byte)puVar28[-0x38] >> 5) & 1) +
                           (short)((ulong)uVar37 >> 0x10);
                  sVar39 = (ushort)(~((byte)puVar28[-0x30] >> 5) & 1) +
                           (short)((ulong)uVar37 >> 0x20);
                  sVar40 = (ushort)(~(byte)(puVar28[-0x28] >> 5) & 1) +
                           (short)((ulong)uVar37 >> 0x30);
                  uVar37 = CONCAT26(sVar40,CONCAT24(sVar39,CONCAT22(sVar38,sVar36)));
                  sVar41 = (ushort)(~(byte)(puVar28[-0x20] >> 5) & 1) + (short)uVar42;
                  sVar43 = (ushort)(~((byte)puVar28[-0x18] >> 5) & 1) +
                           (short)((ulong)uVar42 >> 0x10);
                  sVar44 = (ushort)(~((byte)puVar28[-0x10] >> 5) & 1) +
                           (short)((ulong)uVar42 >> 0x20);
                  sVar45 = (ushort)(~((byte)puVar28[-8] >> 5) & 1) + (short)((ulong)uVar42 >> 0x30);
                  uVar42 = CONCAT26(sVar45,CONCAT24(sVar44,CONCAT22(sVar43,sVar41)));
                  puVar28 = puVar28 + 0x80;
                  sVar46 = (ushort)(~(byte)(uVar51 >> 5) & 1) + (short)uVar48;
                  sVar49 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar48 >> 0x10);
                  sVar50 = (ushort)(~(byte)(*puVar30 >> 5) & 1) + (short)((ulong)uVar48 >> 0x20);
                  sVar52 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar48 >> 0x30);
                  uVar48 = CONCAT26(sVar52,CONCAT24(sVar50,CONCAT22(sVar49,sVar46)));
                  sVar53 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar54;
                  sVar55 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar54 >> 0x10);
                  sVar56 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar54 >> 0x20);
                  sVar57 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar54 >> 0x30);
                  uVar54 = CONCAT26(sVar57,CONCAT24(sVar56,CONCAT22(sVar55,sVar53)));
                } while (uVar8 != uVar29);
                uVar51 = sVar46 + sVar36 + sVar49 + sVar38 + sVar50 + sVar39 + sVar52 + sVar40 +
                         sVar53 + sVar41 + sVar55 + sVar43 + sVar56 + sVar44 + sVar57 + sVar45;
                if (uVar8 < 5) goto LAB_010d7658;
              }
              puVar28 = (ushort *)(lVar23 + lVar26 * 0x10 + 0x2e);
              uVar29 = (ulong)uVar51;
              uVar8 = 4;
              if ((uVar35 & 3) != 0) {
                uVar8 = uVar35 & 3;
              }
              lVar27 = lVar26 + lVar22;
              lVar26 = uVar35 - uVar8;
              lVar27 = uVar8 + lVar27;
              do {
                puVar1 = puVar28 + -0x10;
                puVar30 = puVar28 + -8;
                lVar27 = lVar27 + 4;
                puVar2 = puVar28 + 8;
                uVar51 = *puVar28;
                puVar28 = puVar28 + 0x20;
                uVar47 = CONCAT14(~(byte)(uVar51 >> 5),
                                  (uint)(CONCAT12(~(byte)(*puVar30 >> 5),
                                                  (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                         0x1ffffffff;
                sVar36 = (short)uVar47 + (short)uVar29;
                sVar38 = (short)(uVar47 >> 0x10) + (short)(uVar29 >> 0x10);
                sVar39 = (ushort)(byte)(uVar47 >> 0x20) + (short)(uVar29 >> 0x20);
                sVar40 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar29 >> 0x30);
                uVar29 = CONCAT26(sVar40,CONCAT24(sVar39,CONCAT22(sVar38,sVar36)));
              } while (lVar27 != 0);
              uVar51 = sVar36 + sVar38 + sVar39 + sVar40;
            }
LAB_010d7658:
            lVar27 = lVar26 + lVar22;
            puVar28 = (ushort *)(lVar23 + lVar26 * 0x10 + 0xe);
            do {
              bVar15 = lVar27 != -1;
              lVar27 = lVar27 + 1;
              uVar51 = ((*puVar28 >> 5 ^ 0xffff) & 1) + uVar51;
              puVar28 = puVar28 + 8;
            } while (bVar15);
          }
          if ((*(ushort *)(lVar23 + ((long)(uVar35 << 0x10) >> 0x10) * 0x10 + 0xe) >> 5 & 1) != 0) {
            uVar51 = ((ushort)uVar35 - uVar51) + *(short *)(param_2 + 7);
          }
        }
        sqlite3ExprCodeGetColumnOfTable
                  (plVar33,param_2,param_4,uVar35 & 0xffffffff,iVar11 + 2 + (int)(short)uVar51);
        sVar36 = *(short *)((long)param_2 + 0x36);
      }
      uVar35 = uVar35 + 1;
      lVar22 = lVar22 + -1;
    } while ((long)uVar35 < (long)sVar36);
  }
  if (!bVar14) {
    lVar22 = plVar33[0x13];
    lVar23 = param_3;
    do {
      if ((*(char *)(lVar23 + 0x10) == '\x7f') && (*(char *)(lVar23 + 0x11) == '\x01')) {
        if (*(char *)(lVar23 + 0x12) == '\0') {
          sqlite3CodeRowTriggerDirect(param_1,lVar23,param_2,iVar16,param_9,iVar10 + -1);
        }
        else if (param_1[0x14] == 0) {
          codeReturningTrigger(param_1,lVar23,param_2,iVar16);
        }
      }
      lVar23 = *(long *)(lVar23 + 0x40);
    } while (lVar23 != 0);
    iVar18 = (int)plVar33[0x13];
    if ((int)lVar22 < iVar18) {
      if (iVar18 < *(int *)((long)plVar33 + 0x9c)) {
        puVar21 = (undefined1 *)(plVar33[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar33 + 0x13) = iVar18 + 1;
        *puVar21 = uVar20;
        *(undefined2 *)(puVar21 + 2) = 0;
        *(int *)(puVar21 + 4) = param_4;
        *(int *)(puVar21 + 8) = iVar10 + -1;
        *(undefined8 *)(puVar21 + 0x10) = 0;
        *(undefined4 *)(puVar21 + 0xc) = param_6;
        puVar21[1] = 0;
      }
      else {
        iVar18 = growOp3(plVar33,uVar20,param_4,iVar10 + -1,param_6);
      }
      if (*(char *)(*plVar33 + 99) == '\0') {
        lVar22 = plVar33[0x12] + (long)iVar18 * 0x18;
        *(undefined1 *)(lVar22 + 1) = 0xfd;
        *(int *)(lVar22 + 0x10) = (int)param_7;
      }
      param_11 = -1;
    }
  }
  sqlite3FkCheck(param_1,param_2,iVar16,0,0,0);
LAB_010d788c:
  uVar51 = (ushort)param_10;
  if (*(char *)((long)param_2 + 0x3f) != '\x02') {
    sqlite3GenerateRowIndexDelete(param_1,param_2,param_4,param_5,0,param_11);
    iVar18 = (int)plVar33[0x13];
    if (iVar18 < *(int *)((long)plVar33 + 0x9c)) {
      puVar25 = (undefined4 *)(plVar33[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar33 + 0x13) = iVar18 + 1;
      *puVar25 = 0x80;
      puVar25[1] = param_4;
      puVar25[2] = param_8 & 0xff;
      puVar25[3] = 0;
      *(undefined8 *)(puVar25 + 4) = 0;
      if (*(char *)((long)param_1 + 0x1e) != '\0') goto LAB_010d7918;
LAB_010d7960:
      if (*(char *)(*plVar33 + 99) == '\0') {
        lVar22 = plVar33[0x12] + (long)(int)plVar33[0x13] * 0x18;
        *(undefined1 *)(lVar22 + -0x17) = 0xfa;
        *(undefined8 **)(lVar22 + -8) = param_2;
      }
    }
    else {
      growOp3(plVar33,0x80,param_4,param_8 & 0xff,0);
      if (*(char *)((long)param_1 + 0x1e) == '\0') goto LAB_010d7960;
LAB_010d7918:
      pbVar24 = (byte *)*param_2;
      if (pbVar24 != (byte *)0x0) {
        pbVar31 = (byte *)0x1004db5;
        do {
          bVar12 = *pbVar24;
          if (bVar12 == *pbVar31) {
            if (bVar12 == 0) goto LAB_010d7960;
          }
          else if (sqlite3UpperToLower[bVar12] != sqlite3UpperToLower[*pbVar31]) break;
          pbVar24 = pbVar24 + 1;
          pbVar31 = pbVar31 + 1;
        } while( true );
      }
    }
    if ((param_10 != 0) && (0 < (int)*(uint *)(plVar33 + 0x13))) {
      *(undefined2 *)(plVar33[0x12] + (ulong)*(uint *)(plVar33 + 0x13) * 0x18 + -0x16) = 4;
    }
    if ((-1 < param_11) && (param_11 != param_4)) {
      iVar18 = (int)plVar33[0x13];
      if (iVar18 < *(int *)((long)plVar33 + 0x9c)) {
        puVar25 = (undefined4 *)(plVar33[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar33 + 0x13) = iVar18 + 1;
        *puVar25 = 0x80;
        puVar25[1] = param_11;
        *(undefined8 *)(puVar25 + 2) = 0;
        *(undefined8 *)(puVar25 + 4) = 0;
      }
      else {
        growOp3(plVar33,0x80,param_11,0,0);
      }
    }
    if (0 < (int)*(uint *)(plVar33 + 0x13)) {
      if (param_10 != 2) {
        uVar51 = 0;
      }
      *(ushort *)(plVar33[0x12] + (ulong)*(uint *)(plVar33 + 0x13) * 0x18 + -0x16) = uVar51;
    }
  }
  if ((*(byte *)(*param_1 + 0x31) >> 6 & 1) != 0) {
    lVar22 = param_2[0xc];
    pbVar24 = (byte *)*param_2;
    puVar7 = (uint *)(lVar22 + 0x50);
    if (*(long *)(lVar22 + 0x60) == 0) {
      uVar34 = *(uint *)(lVar22 + 0x54);
    }
    else {
      bVar12 = *pbVar24;
      if (bVar12 == 0) {
        uVar34 = 0;
      }
      else {
        uVar34 = 0;
        pbVar31 = pbVar24;
        do {
          pbVar31 = pbVar31 + 1;
          uVar35 = (ulong)bVar12;
          bVar12 = *pbVar31;
          uVar34 = (uVar34 + (byte)sqlite3UpperToLower[uVar35]) * -0x61c8864f;
        } while (bVar12 != 0);
      }
      uVar17 = *puVar7;
      uVar13 = 0;
      if (uVar17 != 0) {
        uVar13 = uVar34 / uVar17;
      }
      puVar7 = (uint *)(*(long *)(lVar22 + 0x60) + (ulong)(uVar34 - uVar13 * uVar17) * 0x10);
      uVar34 = *puVar7;
    }
    if (uVar34 != 0) {
      puVar21 = (undefined1 *)(puVar7 + 2);
LAB_010d7be4:
      puVar21 = *(undefined1 **)puVar21;
      uVar34 = uVar34 - 1;
      pbVar31 = *(byte **)((long)puVar21 + 0x18);
      pbVar32 = pbVar24;
      do {
        bVar12 = *pbVar31;
        if (bVar12 == *pbVar32) {
          if (bVar12 == 0) goto LAB_010d7a94;
        }
        else if (sqlite3UpperToLower[bVar12] != sqlite3UpperToLower[*pbVar32]) goto LAB_010d7c28;
        pbVar31 = pbVar31 + 1;
        pbVar32 = pbVar32 + 1;
      } while( true );
    }
    puVar21 = findElementWithHash_nullElement;
LAB_010d7a94:
    for (lVar22 = *(long *)((long)puVar21 + 0x10); lVar22 != 0; lVar22 = *(long *)(lVar22 + 0x18)) {
      lVar23 = fkActionTrigger(param_1,param_2,lVar22,0);
      if (lVar23 != 0) {
        sqlite3CodeRowTriggerDirect(param_1,lVar23,param_2,iVar16,2,0);
      }
    }
  }
  for (; param_3 != 0; param_3 = *(long *)(param_3 + 0x40)) {
    if ((*(char *)(param_3 + 0x10) == '\x7f') && (*(char *)(param_3 + 0x11) == '\x02')) {
      if (*(char *)(param_3 + 0x12) == '\0') {
        sqlite3CodeRowTriggerDirect(param_1,param_3,param_2,iVar16,param_9,iVar10 + -1);
      }
      else if (param_1[0x14] == 0) {
        codeReturningTrigger(param_1,param_3,param_2,iVar16);
      }
    }
  }
  lVar22 = plVar33[3];
  if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
    resizeResolveLabel(lVar22,plVar33);
    return;
  }
  *(int *)(*(long *)(lVar22 + 0x50) + (long)-iVar10 * 4) = (int)plVar33[0x13];
  return;
LAB_010d7ca4:
  if (uVar34 == 0) goto code_r0x010d7ca8;
  goto LAB_010d7c60;
code_r0x010d7ca8:
  puVar21 = findElementWithHash_nullElement;
LAB_010d7850:
  if ((*(long *)((long)puVar21 + 0x10) != 0) || (param_3 != 0 || param_2[9] != 0)) {
    if (param_3 != 0) goto LAB_010d7340;
    uVar34 = 0;
    bVar14 = true;
    goto LAB_010d73dc;
  }
LAB_010d7888:
  iVar16 = 0;
  goto LAB_010d788c;
LAB_010d7c28:
  if (uVar34 == 0) goto code_r0x010d7c2c;
  goto LAB_010d7be4;
code_r0x010d7c2c:
  puVar21 = findElementWithHash_nullElement;
  goto LAB_010d7a94;
}

