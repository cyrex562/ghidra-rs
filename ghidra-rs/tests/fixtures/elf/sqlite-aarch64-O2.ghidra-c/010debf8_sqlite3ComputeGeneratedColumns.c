
void sqlite3ComputeGeneratedColumns(long param_1,int param_2,long param_3)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  undefined8 *puVar7;
  ushort uVar8;
  bool bVar9;
  long *plVar10;
  char *pcVar11;
  ulong uVar12;
  int iVar13;
  ulong uVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  int *piVar18;
  long lVar19;
  ushort *puVar20;
  char *pcVar21;
  ulong uVar22;
  ushort *puVar23;
  undefined8 *puVar24;
  short sVar25;
  short sVar27;
  short sVar28;
  undefined8 uVar26;
  short sVar29;
  short sVar30;
  short sVar32;
  short sVar33;
  undefined8 uVar31;
  short sVar34;
  short sVar35;
  uint5 uVar36;
  short sVar38;
  short sVar39;
  ushort uVar40;
  undefined8 uVar37;
  short sVar41;
  short sVar42;
  short sVar44;
  short sVar45;
  undefined8 uVar43;
  short sVar46;
  undefined1 auStack_a0 [8];
  code *local_98;
  undefined8 local_90;
  undefined8 uStack_88;
  ushort local_7c;
  long local_78;
  
  sqlite3TableAffinity(*(undefined8 *)(param_1 + 0x10),param_3,param_2);
  if ((*(byte *)(param_3 + 0x30) >> 6 & 1) != 0) {
    plVar10 = *(long **)(param_1 + 0x10);
    if (*(char *)(*plVar10 + 99) == '\0') {
      pcVar11 = (char *)(plVar10[0x12] + (long)(int)plVar10[0x13] * 0x18 + -0x18);
    }
    else {
      pcVar11 = &sqlite3VdbeGetOp_dummy;
    }
    if (*pcVar11 == ']') {
      pcVar11[0xc] = '\x01';
      pcVar11[0xd] = '\0';
      pcVar11[0xe] = '\0';
      pcVar11[0xf] = '\0';
    }
    else if ((*pcVar11 == '^') && (pcVar11 = *(char **)(pcVar11 + 0x10), *pcVar11 != '\0')) {
      iVar13 = 0;
      lVar16 = 0xe;
      pcVar21 = pcVar11;
      do {
        uVar40 = *(ushort *)(*(long *)(param_3 + 8) + lVar16);
        if ((uVar40 >> 5 & 1) == 0) {
          if ((uVar40 >> 6 & 1) != 0) {
            *pcVar21 = '@';
          }
          iVar13 = iVar13 + 1;
        }
        pcVar21 = pcVar11 + iVar13;
        lVar16 = lVar16 + 0x10;
      } while (*pcVar21 != '\0');
    }
  }
  uVar12 = (ulong)*(short *)(param_3 + 0x36);
  if (0 < (long)uVar12) {
    uVar14 = uVar12;
    puVar20 = (ushort *)(*(long *)(param_3 + 8) + 0xe);
    do {
      if ((*puVar20 & 0x60) != 0) {
        *puVar20 = *puVar20 | 0x80;
      }
      uVar14 = uVar14 - 1;
      puVar20 = puVar20 + 8;
    } while (uVar14 != 0);
  }
  local_90 = 0;
  uStack_88 = 0;
  local_98 = exprColumnFlagUnion;
  *(int *)(param_1 + 0x40) = -param_2;
  local_78 = param_3;
  do {
    if ((short)uVar12 < 1) goto LAB_010df008;
    lVar16 = 0;
    uVar12 = 0;
    puVar24 = (undefined8 *)0x0;
    bVar9 = false;
    do {
      puVar7 = (undefined8 *)(*(long *)(param_3 + 8) + uVar12 * 0x10);
      uVar40 = *(ushort *)((long)puVar7 + 0xe);
      if ((uVar40 >> 7 & 1) != 0) {
        uVar8 = *(ushort *)((long)puVar7 + 0xc);
        local_7c = 0;
        *(ushort *)((long)puVar7 + 0xe) = uVar40 | 0x100;
        if ((((uVar8 == 0) || (*(char *)(param_3 + 0x3f) != '\0')) ||
            (piVar18 = *(int **)(param_3 + 0x50), piVar18 == (int *)0x0)) ||
           ((*piVar18 < (int)(uint)uVar8 || (*(long *)(piVar18 + (ulong)uVar8 * 6 + -4) == 0)))) {
          *(ushort *)((long)puVar7 + 0xe) = uVar40 & 0xfeff;
        }
        else {
          walkExpr(auStack_a0);
          *(ushort *)((long)puVar7 + 0xe) = *(ushort *)((long)puVar7 + 0xe) & 0xfeff;
          if ((local_7c >> 7 & 1) != 0) {
            puVar24 = puVar7;
            goto LAB_010ded9c;
          }
        }
        uVar8 = (ushort)uVar12;
        uVar40 = uVar8;
        if ((((uint)uVar12 >> 0xf & 1) == 0) && ((*(uint *)(param_3 + 0x30) >> 5 & 1) != 0)) {
          lVar15 = *(long *)(param_3 + 8);
          if (uVar8 == 0) {
            uVar40 = 0;
          }
          else {
            if (uVar12 < 5) {
              lVar17 = 0;
              uVar40 = 0;
            }
            else {
              if (uVar12 < 0x11) {
                lVar17 = 0;
                uVar40 = 0;
              }
              else {
                uVar26 = 0;
                uVar31 = 0;
                uVar37 = 0;
                uVar43 = 0;
                puVar20 = (ushort *)(lVar15 + 0x8e);
                uVar14 = 0x10;
                if ((uVar12 & 0xf) != 0) {
                  uVar14 = uVar12 & 0xf;
                }
                lVar17 = uVar12 - uVar14;
                uVar22 = uVar12;
                do {
                  uVar22 = uVar22 - 0x10;
                  uVar40 = *puVar20;
                  puVar2 = puVar20 + 8;
                  puVar23 = puVar20 + 0x10;
                  puVar3 = puVar20 + 0x18;
                  puVar1 = puVar20 + 0x20;
                  puVar4 = puVar20 + 0x28;
                  puVar5 = puVar20 + 0x30;
                  puVar6 = puVar20 + 0x38;
                  sVar25 = (ushort)(~(byte)(puVar20[-0x40] >> 5) & 1) + (short)uVar26;
                  sVar27 = (ushort)(~((byte)puVar20[-0x38] >> 5) & 1) +
                           (short)((ulong)uVar26 >> 0x10);
                  sVar28 = (ushort)(~((byte)puVar20[-0x30] >> 5) & 1) +
                           (short)((ulong)uVar26 >> 0x20);
                  sVar29 = (ushort)(~(byte)(puVar20[-0x28] >> 5) & 1) +
                           (short)((ulong)uVar26 >> 0x30);
                  uVar26 = CONCAT26(sVar29,CONCAT24(sVar28,CONCAT22(sVar27,sVar25)));
                  sVar30 = (ushort)(~(byte)(puVar20[-0x20] >> 5) & 1) + (short)uVar31;
                  sVar32 = (ushort)(~((byte)puVar20[-0x18] >> 5) & 1) +
                           (short)((ulong)uVar31 >> 0x10);
                  sVar33 = (ushort)(~((byte)puVar20[-0x10] >> 5) & 1) +
                           (short)((ulong)uVar31 >> 0x20);
                  sVar34 = (ushort)(~((byte)puVar20[-8] >> 5) & 1) + (short)((ulong)uVar31 >> 0x30);
                  uVar31 = CONCAT26(sVar34,CONCAT24(sVar33,CONCAT22(sVar32,sVar30)));
                  puVar20 = puVar20 + 0x80;
                  sVar35 = (ushort)(~(byte)(uVar40 >> 5) & 1) + (short)uVar37;
                  sVar38 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)((ulong)uVar37 >> 0x10);
                  sVar39 = (ushort)(~(byte)(*puVar23 >> 5) & 1) + (short)((ulong)uVar37 >> 0x20);
                  sVar41 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)((ulong)uVar37 >> 0x30);
                  uVar37 = CONCAT26(sVar41,CONCAT24(sVar39,CONCAT22(sVar38,sVar35)));
                  sVar42 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar43;
                  sVar44 = (ushort)(~(byte)(*puVar4 >> 5) & 1) + (short)((ulong)uVar43 >> 0x10);
                  sVar45 = (ushort)(~(byte)(*puVar5 >> 5) & 1) + (short)((ulong)uVar43 >> 0x20);
                  sVar46 = (ushort)(~(byte)(*puVar6 >> 5) & 1) + (short)((ulong)uVar43 >> 0x30);
                  uVar43 = CONCAT26(sVar46,CONCAT24(sVar45,CONCAT22(sVar44,sVar42)));
                } while (uVar14 != uVar22);
                uVar40 = sVar35 + sVar25 + sVar38 + sVar27 + sVar39 + sVar28 + sVar41 + sVar29 +
                         sVar42 + sVar30 + sVar44 + sVar32 + sVar45 + sVar33 + sVar46 + sVar34;
                if (uVar14 < 5) goto LAB_010defac;
              }
              lVar19 = lVar17 + lVar16;
              puVar20 = (ushort *)(lVar15 + lVar17 * 0x10 + 0x2e);
              uVar22 = (ulong)uVar40;
              uVar14 = 4;
              if ((uVar12 & 3) != 0) {
                uVar14 = uVar12 & 3;
              }
              lVar17 = uVar12 - uVar14;
              lVar19 = uVar14 + lVar19;
              do {
                puVar1 = puVar20 + -0x10;
                puVar23 = puVar20 + -8;
                lVar19 = lVar19 + 4;
                puVar2 = puVar20 + 8;
                uVar40 = *puVar20;
                puVar20 = puVar20 + 0x20;
                uVar36 = CONCAT14(~(byte)(uVar40 >> 5),
                                  (uint)(CONCAT12(~(byte)(*puVar23 >> 5),
                                                  (ushort)(~(byte)(*puVar1 >> 5) & 1)) & 0x1ffff)) &
                         0x1ffffffff;
                sVar25 = (short)uVar36 + (short)uVar22;
                sVar27 = (short)(uVar36 >> 0x10) + (short)(uVar22 >> 0x10);
                sVar28 = (ushort)(byte)(uVar36 >> 0x20) + (short)(uVar22 >> 0x20);
                sVar29 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar22 >> 0x30);
                uVar22 = CONCAT26(sVar29,CONCAT24(sVar28,CONCAT22(sVar27,sVar25)));
              } while (lVar19 != 0);
              uVar40 = sVar25 + sVar27 + sVar28 + sVar29;
            }
LAB_010defac:
            lVar19 = lVar17 + lVar16;
            puVar20 = (ushort *)(lVar15 + lVar17 * 0x10 + 0xe);
            do {
              bVar9 = lVar19 != -1;
              lVar19 = lVar19 + 1;
              uVar40 = ((*puVar20 >> 5 ^ 0xffff) & 1) + uVar40;
              puVar20 = puVar20 + 8;
            } while (bVar9);
          }
          if ((*(ushort *)(lVar15 + ((long)(uVar12 << 0x10) >> 0x10) * 0x10 + 0xe) >> 5 & 1) != 0) {
            uVar40 = (uVar8 - uVar40) + *(short *)(param_3 + 0x38);
          }
        }
        sqlite3ExprCodeGeneratedColumn(param_1,param_3,puVar7,param_2 + (short)uVar40);
        bVar9 = true;
        *(ushort *)((long)puVar7 + 0xe) = *(ushort *)((long)puVar7 + 0xe) & 0xff7f;
      }
LAB_010ded9c:
      uVar12 = uVar12 + 1;
      lVar16 = lVar16 + -1;
    } while ((long)uVar12 < (long)(short)*(ushort *)(param_3 + 0x36));
  } while ((puVar24 != (undefined8 *)0x0) && (uVar12 = (ulong)*(ushort *)(param_3 + 0x36), bVar9));
  if (puVar24 != (undefined8 *)0x0) {
    sqlite3ErrorMsg(param_1,"generated column loop on \"%s\"",*puVar24);
  }
LAB_010df008:
  *(undefined4 *)(param_1 + 0x40) = 0;
  return;
}

