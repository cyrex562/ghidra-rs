
void sqlite3ExprCodeGetColumnOfTable
               (long *param_1,long param_2,ulong param_3,ulong param_4,ulong param_5)

{
  ushort *puVar1;
  undefined8 *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ushort *puVar7;
  uint uVar8;
  ulong uVar9;
  int iVar10;
  ushort uVar11;
  undefined8 uVar12;
  int iVar13;
  uint uVar14;
  undefined4 uVar15;
  ulong uVar16;
  undefined1 uVar17;
  undefined4 *puVar18;
  int *piVar19;
  long lVar20;
  long lVar21;
  long lVar22;
  long lVar23;
  undefined1 *puVar24;
  ushort *puVar25;
  ulong uVar26;
  ushort *puVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  short sVar31;
  short sVar32;
  short sVar34;
  short sVar35;
  undefined8 uVar33;
  short sVar36;
  short sVar37;
  uint5 uVar38;
  short sVar40;
  short sVar41;
  ushort uVar42;
  undefined8 uVar39;
  short sVar43;
  short sVar44;
  short sVar46;
  short sVar47;
  undefined8 uVar45;
  short sVar48;
  long local_38;
  
  uVar14 = (uint)param_4;
  iVar13 = (int)param_3;
  uVar15 = (undefined4)param_5;
  if (param_2 == 0) {
    iVar10 = (int)param_1[0x13];
    if (iVar10 < *(int *)((long)param_1 + 0x9c)) {
      puVar18 = (undefined4 *)(param_1[0x12] + (long)iVar10 * 0x18);
      *(int *)(param_1 + 0x13) = iVar10 + 1;
      *puVar18 = 0x5c;
      puVar18[1] = iVar13;
      puVar18[2] = uVar14;
      puVar18[3] = uVar15;
LAB_010a51b4:
      *(undefined8 *)(puVar18 + 4) = 0;
      return;
    }
    uVar12 = 0x5c;
    goto LAB_010a51f8;
  }
  if (((int)uVar14 < 0) || (uVar14 == (int)*(short *)(param_2 + 0x34))) {
    iVar10 = (int)param_1[0x13];
    if (iVar10 < *(int *)((long)param_1 + 0x9c)) {
      puVar18 = (undefined4 *)(param_1[0x12] + (long)iVar10 * 0x18);
      *(int *)(param_1 + 0x13) = iVar10 + 1;
      *puVar18 = 0x85;
      puVar18[1] = iVar13;
      puVar18[2] = uVar15;
      puVar18[3] = 0;
      goto LAB_010a51b4;
    }
    uVar12 = 0x85;
    param_4 = param_5 & 0xffffffff;
    param_5 = 0;
    goto LAB_010a51f8;
  }
  if (*(char *)(param_2 + 0x3f) == '\x01') {
    uVar17 = 0xac;
    uVar16 = param_4 & 0xffffffff;
  }
  else {
    lVar20 = *(long *)(param_2 + 8);
    puVar2 = (undefined8 *)(lVar20 + (param_4 & 0xffffffff) * 0x10);
    uVar42 = *(ushort *)((long)puVar2 + 0xe);
    if ((uVar42 >> 5 & 1) != 0) {
      lVar20 = param_1[3];
      if ((uVar42 >> 8 & 1) == 0) {
        uVar15 = *(undefined4 *)(lVar20 + 0x40);
        *(ushort *)((long)puVar2 + 0xe) = uVar42 | 0x100;
        *(int *)(lVar20 + 0x40) = iVar13 + 1;
        sqlite3ExprCodeGeneratedColumn(lVar20,param_2,puVar2,param_5 & 0xffffffff);
        uVar42 = *(ushort *)((long)puVar2 + 0xe);
        *(undefined4 *)(lVar20 + 0x40) = uVar15;
        *(ushort *)((long)puVar2 + 0xe) = uVar42 & 0xfeff;
        return;
      }
      sqlite3ErrorMsg(lVar20,"generated column loop on \"%s\"",*puVar2);
      return;
    }
    if ((*(uint *)(param_2 + 0x30) >> 7 & 1) == 0) {
      uVar11 = (ushort)param_4;
      uVar42 = uVar11;
      if (((uVar14 >> 0xf & 1) == 0) && ((*(uint *)(param_2 + 0x30) >> 5 & 1) != 0)) {
        uVar8 = uVar14 & 0x7fff;
        uVar16 = (ulong)uVar8;
        if ((param_4 & 0xffff) == 0) {
          uVar42 = 0;
        }
        else {
          if (uVar8 < 5) {
            lVar21 = 0;
            uVar42 = 0;
          }
          else {
            if (uVar8 < 0x11) {
              lVar21 = 0;
              uVar42 = 0;
            }
            else {
              uVar12 = 0;
              uVar33 = 0;
              uVar39 = 0;
              uVar45 = 0;
              puVar25 = (ushort *)(lVar20 + 0x8e);
              uVar9 = 0x10;
              if ((param_4 & 0xf) != 0) {
                uVar9 = uVar16 & 0xf;
              }
              uVar26 = (ulong)(uVar14 & 0x7fff);
              lVar21 = uVar16 - uVar9;
              do {
                uVar26 = uVar26 - 0x10;
                uVar42 = *puVar25;
                puVar3 = puVar25 + 8;
                puVar27 = puVar25 + 0x10;
                puVar4 = puVar25 + 0x18;
                puVar1 = puVar25 + 0x20;
                puVar5 = puVar25 + 0x28;
                puVar6 = puVar25 + 0x30;
                puVar7 = puVar25 + 0x38;
                sVar28 = (ushort)(~(byte)(puVar25[-0x40] >> 5) & 1) + (short)uVar12;
                sVar29 = (ushort)(~((byte)puVar25[-0x38] >> 5) & 1) + (short)((ulong)uVar12 >> 0x10)
                ;
                sVar30 = (ushort)(~((byte)puVar25[-0x30] >> 5) & 1) + (short)((ulong)uVar12 >> 0x20)
                ;
                sVar31 = (ushort)(~(byte)(puVar25[-0x28] >> 5) & 1) + (short)((ulong)uVar12 >> 0x30)
                ;
                uVar12 = CONCAT26(sVar31,CONCAT24(sVar30,CONCAT22(sVar29,sVar28)));
                sVar32 = (ushort)(~(byte)(puVar25[-0x20] >> 5) & 1) + (short)uVar33;
                sVar34 = (ushort)(~((byte)puVar25[-0x18] >> 5) & 1) + (short)((ulong)uVar33 >> 0x10)
                ;
                sVar35 = (ushort)(~((byte)puVar25[-0x10] >> 5) & 1) + (short)((ulong)uVar33 >> 0x20)
                ;
                sVar36 = (ushort)(~((byte)puVar25[-8] >> 5) & 1) + (short)((ulong)uVar33 >> 0x30);
                uVar33 = CONCAT26(sVar36,CONCAT24(sVar35,CONCAT22(sVar34,sVar32)));
                puVar25 = puVar25 + 0x80;
                sVar37 = (ushort)(~(byte)(uVar42 >> 5) & 1) + (short)uVar39;
                sVar40 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar39 >> 0x10);
                sVar41 = (ushort)(~(byte)(*puVar27 >> 5) & 1) + (short)((ulong)uVar39 >> 0x20);
                sVar43 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar39 >> 0x30);
                uVar39 = CONCAT26(sVar43,CONCAT24(sVar41,CONCAT22(sVar40,sVar37)));
                sVar44 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar45;
                sVar46 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar45 >> 0x10);
                sVar47 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar45 >> 0x20);
                sVar48 = (ushort)(~(byte)(*puVar7 >> 5) & 1) + (short)((ulong)uVar45 >> 0x30);
                uVar45 = CONCAT26(sVar48,CONCAT24(sVar47,CONCAT22(sVar46,sVar44)));
              } while (uVar9 != uVar26);
              uVar42 = sVar37 + sVar28 + sVar40 + sVar29 + sVar41 + sVar30 + sVar43 + sVar31 +
                       sVar44 + sVar32 + sVar46 + sVar34 + sVar47 + sVar35 + sVar48 + sVar36;
              if (uVar9 < 5) goto LAB_010a5470;
            }
            uVar26 = (ulong)uVar42;
            uVar9 = 4;
            if ((param_4 & 3) != 0) {
              uVar9 = uVar16 & 3;
            }
            lVar22 = lVar21 * 0x10;
            lVar23 = uVar9 + lVar21;
            lVar21 = uVar16 - uVar9;
            lVar23 = lVar23 - uVar16;
            puVar25 = (ushort *)(lVar20 + lVar22 + 0x2e);
            do {
              puVar1 = puVar25 + -0x10;
              puVar27 = puVar25 + -8;
              lVar23 = lVar23 + 4;
              puVar3 = puVar25 + 8;
              uVar42 = *puVar25;
              puVar25 = puVar25 + 0x20;
              uVar38 = CONCAT14(~(byte)(uVar42 >> 5),
                                (uint)(CONCAT12(~(byte)(*puVar27 >> 5),
                                                (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                       0x1ffffffff;
              sVar28 = (short)uVar38 + (short)uVar26;
              sVar29 = (short)(uVar38 >> 0x10) + (short)(uVar26 >> 0x10);
              sVar30 = (ushort)(byte)(uVar38 >> 0x20) + (short)(uVar26 >> 0x20);
              sVar31 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)(uVar26 >> 0x30);
              uVar26 = CONCAT26(sVar31,CONCAT24(sVar30,CONCAT22(sVar29,sVar28)));
            } while (lVar23 != 0);
            uVar42 = sVar28 + sVar29 + sVar30 + sVar31;
          }
LAB_010a5470:
          lVar22 = uVar16 - lVar21;
          puVar25 = (ushort *)(lVar20 + lVar21 * 0x10 + 0xe);
          do {
            lVar22 = lVar22 + -1;
            uVar42 = ((*puVar25 >> 5 ^ 0xffff) & 1) + uVar42;
            puVar25 = puVar25 + 8;
          } while (lVar22 != 0);
        }
        if ((*(ushort *)(lVar20 + uVar16 * 0x10 + 0xe) >> 5 & 1) != 0) {
          uVar42 = (uVar11 - uVar42) + *(short *)(param_2 + 0x38);
        }
      }
LAB_010a54b0:
      uVar16 = (ulong)(uint)(int)(short)uVar42;
      uVar17 = 0x5c;
    }
    else {
      for (lVar20 = *(long *)(param_2 + 0x10);
          (lVar20 != 0 && ((*(ushort *)(lVar20 + 99) & 3) != 2)); lVar20 = *(long *)(lVar20 + 0x28))
      {
      }
      if ((ulong)*(ushort *)(lVar20 + 0x60) != 0) {
        uVar16 = 0;
        do {
          if ((uint)*(ushort *)(*(long *)(lVar20 + 8) + uVar16 * 2) == (uVar14 & 0xffff)) {
            uVar42 = (ushort)uVar16;
            goto LAB_010a54b0;
          }
          uVar16 = uVar16 + 1;
        } while (*(ushort *)(lVar20 + 0x60) != uVar16);
      }
      uVar17 = 0x5c;
      uVar16 = 0xffffffff;
    }
  }
  iVar10 = (int)param_1[0x13];
  if (iVar10 < *(int *)((long)param_1 + 0x9c)) {
    puVar24 = (undefined1 *)(param_1[0x12] + (long)iVar10 * 0x18);
    *(int *)(param_1 + 0x13) = iVar10 + 1;
    *puVar24 = uVar17;
    *(undefined2 *)(puVar24 + 2) = 0;
    *(int *)(puVar24 + 4) = iVar13;
    *(int *)(puVar24 + 8) = (int)uVar16;
    *(undefined4 *)(puVar24 + 0xc) = uVar15;
    *(undefined8 *)(puVar24 + 0x10) = 0;
    puVar24[1] = 0;
  }
  else {
    param_4 = param_4 & 0xffffffff;
    param_5 = param_5 & 0xffffffff;
    growOp3(param_1,uVar17,param_3,uVar16);
  }
  if ((*(char *)(param_2 + 0x3f) != '\x02') && (local_38 = 0, *(char *)(param_2 + 0x3f) == '\0')) {
    lVar20 = *(long *)(param_2 + 8) + (param_4 & 0xffffffff) * 0x10;
    uVar42 = *(ushort *)(lVar20 + 0xc);
    if ((uVar42 != 0) &&
       (((piVar19 = *(int **)(param_2 + 0x50), piVar19 != (int *)0x0 &&
         ((int)(uint)uVar42 <= *piVar19)) && (*(long *)(piVar19 + (ulong)uVar42 * 6 + -4) != 0)))) {
      param_5 = param_5 & 0xffffffff;
      valueFromExpr(*param_1,*(long *)(piVar19 + (ulong)uVar42 * 6 + -4),
                    *(undefined1 *)(*param_1 + 0x60),*(undefined1 *)(lVar20 + 9),&local_38);
      if (local_38 != 0) {
        lVar20 = *param_1;
        if (*(char *)(lVar20 + 99) == '\0') {
          lVar20 = param_1[0x12] + (long)(int)param_1[0x13] * 0x18;
          *(undefined1 *)(lVar20 + -0x17) = 0xf5;
          *(long *)(lVar20 + -8) = local_38;
        }
        else if (*(long *)(lVar20 + 0x2f8) == 0) {
          sqlite3ValueFree(local_38);
        }
        else {
          freeP4Mem(lVar20,local_38);
        }
      }
    }
  }
  if (*(char *)(*(long *)(param_2 + 8) + (param_4 & 0xffffffff) * 0x10 + 9) != 'E') {
    return;
  }
  if (*(char *)(param_2 + 0x3f) == '\x01') {
    return;
  }
  iVar13 = (int)param_1[0x13];
  if (iVar13 < *(int *)((long)param_1 + 0x9c)) {
    puVar18 = (undefined4 *)(param_1[0x12] + (long)iVar13 * 0x18);
    *(int *)(param_1 + 0x13) = iVar13 + 1;
    *puVar18 = 0x55;
    puVar18[1] = (int)param_5;
    *(undefined8 *)(puVar18 + 2) = 0;
    *(undefined8 *)(puVar18 + 4) = 0;
    return;
  }
  uVar12 = 0x55;
  param_3 = param_5 & 0xffffffff;
  param_4 = 0;
  param_5 = 0;
LAB_010a51f8:
  growOp3(param_1,uVar12,param_3,param_4,param_5);
  return;
}

