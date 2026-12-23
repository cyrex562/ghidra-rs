
undefined8 isLikeOrGlob(long *param_1,long param_2,undefined8 *param_3,uint *param_4,uint *param_5)

{
  char *pcVar1;
  char *pcVar2;
  c_char cVar3;
  c_char cVar4;
  c_char cVar5;
  char cVar6;
  c_char cVar7;
  byte bVar8;
  ushort uVar9;
  ushort uVar10;
  char cVar11;
  int iVar12;
  long lVar13;
  undefined8 *puVar14;
  usize uVar15;
  undefined8 *puVar16;
  uint uVar17;
  long *plVar18;
  undefined8 uVar19;
  ulong uVar20;
  undefined1 *puVar21;
  c_char cVar22;
  c_char *pcVar23;
  char *pcVar24;
  long lVar25;
  char *pcVar26;
  int iVar27;
  long lVar28;
  c_char cVar29;
  undefined8 uVar30;
  undefined1 auStack_68 [8];
  
  if (*(int **)(param_2 + 0x20) == (int *)0x0) {
    return 0;
  }
  lVar25 = *param_1;
  iVar12 = **(int **)(param_2 + 0x20);
  lVar13 = sqlite3FindFunction(lVar25,*(undefined8 *)(param_2 + 8),iVar12,1,0);
  if (lVar13 == 0) {
    return 0;
  }
  if ((*(uint *)(lVar13 + 4) >> 2 & 1) == 0) {
    return 0;
  }
  pcVar23 = *(c_char **)(lVar13 + 8);
  cVar3 = *pcVar23;
  cVar4 = pcVar23[1];
  cVar5 = pcVar23[2];
  if (iVar12 < 3) {
    cVar29 = 0;
  }
  else {
    pcVar26 = *(char **)(*(long *)(param_2 + 0x20) + 0x38);
    if (*pcVar26 != 't') {
      return 0;
    }
    pcVar23 = *(c_char **)(pcVar26 + 8);
    cVar29 = *pcVar23;
    if (cVar29 == 0) {
      return 0;
    }
    if (pcVar23[1] != 0) {
      return 0;
    }
    if (cVar29 == cVar3) {
      return 0;
    }
    if (cVar29 == cVar4) {
      return 0;
    }
  }
  *param_5 = (*(uint *)(lVar13 + 4) >> 3 ^ 0xffffffff) & 1;
  pcVar26 = *(char **)(*(long *)(param_2 + 0x20) + 8);
  while ((pcVar26 != (char *)0x0 && (((byte)pcVar26[5] >> 4 & 1) != 0))) {
    pcVar26 = *(char **)(pcVar26 + 0x10);
  }
  cVar6 = *pcVar26;
  pcVar24 = *(char **)(*(long *)(param_2 + 0x20) + 0x20);
  if (cVar6 == -0x65) {
    if (*(char *)(lVar25 + 0x32) < '\0') goto LAB_010cb10c;
    plVar18 = (long *)param_1[0x25];
    iVar12 = (int)*(short *)(pcVar26 + 0x30);
    if ((plVar18 == (long *)0x0) ||
       (lVar13 = plVar18[0x11] + (long)iVar12 * 0x38, (*(ushort *)(lVar13 + -0x30) & 1) != 0)) {
      puVar14 = (undefined8 *)0x0;
LAB_010cb140:
      pcVar23 = (c_char *)0x0;
    }
    else {
      lVar28 = *plVar18;
      if (lVar28 == 0) {
        puVar14 = (undefined8 *)sqlite3Malloc(0x38);
      }
      else {
        puVar14 = (undefined8 *)sqlite3DbMallocRawNN(lVar28,0x38);
      }
      if (puVar14 == (undefined8 *)0x0) goto LAB_010cb140;
      puVar14[1] = 0;
      *puVar14 = 0;
      puVar14[3] = 0;
      puVar14[2] = 0;
      puVar14[5] = 0;
      puVar14[4] = 0;
      puVar14[5] = lVar28;
      puVar14[6] = 0;
      *(undefined2 *)(puVar14 + 1) = 1;
      uVar30 = *(undefined8 *)(lVar13 + -0x38);
      uVar19 = *(undefined8 *)(lVar13 + -0x28);
      puVar14[1] = *(undefined8 *)(lVar13 + -0x30);
      *puVar14 = uVar30;
      uVar9 = *(ushort *)(puVar14 + 1);
      puVar14[2] = uVar19;
      uVar17 = uVar9 & 0xfffffbff;
      uVar20 = (ulong)uVar17;
      uVar10 = (ushort)uVar17;
      *(ushort *)(puVar14 + 1) = uVar10;
      if (((uVar9 & 0x12) != 0) && ((*(ushort *)(lVar13 + -0x30) >> 0xb & 1) == 0)) {
        *(ushort *)(puVar14 + 1) = uVar10 | 0x1000;
        sqlite3VdbeMemMakeWriteable();
        uVar20 = (ulong)*(ushort *)(puVar14 + 1);
      }
      if ((1L << (uVar20 & 0x3f) & 0x4000400040004U) == 0) goto LAB_010cb140;
      if (((((uint)uVar20 ^ 0xffffffff) & 0x202) == 0) && (*(char *)((long)puVar14 + 10) == '\x01'))
      {
        pcVar23 = (c_char *)puVar14[2];
      }
      else {
        if ((uVar20 & 1) != 0) goto LAB_010cb140;
        pcVar23 = (c_char *)valueToText(puVar14,1);
      }
    }
    uVar17 = 0x80000000;
    if (iVar12 < 0x20) {
      uVar17 = 1 << (ulong)(iVar12 - 1U & 0x1f);
    }
    *(uint *)(param_1[2] + 0x11c) = *(uint *)(param_1[2] + 0x11c) | uVar17;
    if (pcVar23 != (c_char *)0x0) {
LAB_010cb170:
      cVar7 = *pcVar23;
      uVar19 = 0;
      if ((((cVar7 == 0) || (cVar7 == cVar3)) || (cVar7 == cVar4)) || (cVar7 == cVar5))
      goto LAB_010cb114;
      iVar12 = 0;
      cVar22 = cVar7;
      do {
        iVar27 = (int)((long)iVar12 + 1);
        if (cVar22 == cVar29) {
          if (pcVar23[(long)iVar12 + 1] != 0) {
            iVar27 = iVar12 + 2;
          }
        }
        cVar22 = pcVar23[iVar27];
        iVar12 = iVar27;
      } while (((cVar22 != 0 && cVar22 != cVar3) && cVar22 != cVar4) && cVar22 != cVar5);
      if (((iVar27 != 0) && (pcVar23[(long)iVar27 + -1] != 0xff)) &&
         ((1 < iVar27 || (cVar7 != cVar29)))) {
        if (cVar22 == cVar3) {
          uVar17 = (uint)(pcVar23[(long)iVar27 + 1] == 0);
        }
        else {
          uVar17 = 0;
        }
        *param_4 = uVar17;
        uVar15 = strlen(pcVar23);
        uVar20 = uVar15 & 0x3fffffff;
        puVar16 = (undefined8 *)sqlite3DbMallocRawNN(lVar25,uVar20 + 0x49);
        if (puVar16 != (undefined8 *)0x0) {
          pcVar2 = (char *)(puVar16 + 9);
          puVar16[8] = 0;
          puVar16[1] = 0;
          *puVar16 = 0;
          puVar16[3] = 0;
          puVar16[2] = 0;
          *(undefined1 *)puVar16 = 0x74;
          puVar16[5] = 0;
          puVar16[4] = 0;
          puVar16[7] = 0;
          puVar16[6] = 0;
          *(undefined2 *)((long)puVar16 + 0x32) = 0xffff;
          puVar16[1] = pcVar2;
          if (uVar20 != 0) {
            memcpyFast((____u8)(puVar16 + 9),pcVar23,uVar20);
          }
          pcVar2[uVar20] = '\0';
          *(undefined4 *)(puVar16 + 5) = 1;
          pcVar2[iVar27] = '\0';
          if (iVar27 < 1) {
            uVar20 = 0;
          }
          else {
            uVar20 = 0;
            iVar12 = 0;
            do {
              lVar13 = (long)iVar12;
              if (pcVar2[lVar13] == cVar29) {
                lVar13 = lVar13 + 1;
              }
              iVar12 = (int)lVar13 + 1;
              pcVar2[uVar20] = pcVar2[lVar13];
              uVar20 = uVar20 + 1;
            } while (iVar12 < iVar27);
          }
          pcVar1 = pcVar2 + (uVar20 & 0xffffffff);
          *pcVar1 = '\0';
          if (((*pcVar24 != -0x5a) || (cVar11 = sqlite3ExprAffinity(pcVar24), cVar11 != 'B')) ||
             (((pcVar24[7] & 3U) == 0 &&
              ((*(long *)(pcVar24 + 0x40) != 0 &&
               (*(char *)(*(long *)(pcVar24 + 0x40) + 0x3f) == '\x01')))))) {
            iVar12 = sqlite3AtoF(puVar16 + 9,auStack_68,uVar20 & 0xffffffff,1);
            if ((0 < iVar12) || (((int)uVar20 == 1 && (*pcVar2 == '-')))) {
LAB_010cb478:
              sqlite3ExprDeleteNN(lVar25,puVar16);
              sqlite3ValueFree(puVar14);
              return 0;
            }
            cVar11 = pcVar1[-1];
            pcVar1[-1] = cVar11 + '\x01';
            iVar12 = sqlite3AtoF(puVar16 + 9,auStack_68,uVar20 & 0xffffffff,1);
            pcVar1[-1] = cVar11;
            if (0 < iVar12) goto LAB_010cb478;
          }
        }
        *param_3 = puVar16;
        if (cVar6 == -0x65) {
          plVar18 = (long *)param_1[2];
          uVar19 = 1;
          uVar17 = 0x80000000;
          if (*(short *)(pcVar26 + 0x30) < 0x20) {
            uVar17 = 1 << (ulong)((int)*(short *)(pcVar26 + 0x30) - 1U & 0x1f);
          }
          *(uint *)((long)plVar18 + 0x11c) = uVar17 | *(uint *)((long)plVar18 + 0x11c);
          if ((*param_4 != 0) && (*(char *)(*(long *)(pcVar26 + 8) + 1) != '\0')) {
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar12 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar12;
            }
            else {
              bVar8 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar8;
              iVar12 = *(int *)((long)param_1 + (ulong)bVar8 * 4 + 200);
            }
            sqlite3ExprCodeTarget(param_1,pcVar26,iVar12);
            if (*(char *)(*plVar18 + 99) == '\0') {
              puVar21 = (undefined1 *)(plVar18[0x12] + (long)(int)plVar18[0x13] * 0x18 + -0x18);
            }
            else {
              puVar21 = &sqlite3VdbeGetOp_dummy;
            }
            *(undefined4 *)(puVar21 + 0xc) = 0;
            if (iVar12 != 0) {
              bVar8 = *(byte *)((long)param_1 + 0x1f);
              if (bVar8 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar8 + 1;
                *(int *)((long)param_1 + (ulong)bVar8 * 4 + 200) = iVar12;
              }
            }
            uVar19 = 1;
          }
        }
        else {
          uVar19 = 1;
        }
        goto LAB_010cb114;
      }
    }
  }
  else if (cVar6 == 't') {
    pcVar23 = *(c_char **)(pcVar26 + 8);
    puVar14 = (undefined8 *)0x0;
    if (pcVar23 != (c_char *)0x0) goto LAB_010cb170;
  }
  else {
LAB_010cb10c:
    puVar14 = (undefined8 *)0x0;
  }
  uVar19 = 0;
LAB_010cb114:
  sqlite3ValueFree(puVar14);
  return uVar19;
}

