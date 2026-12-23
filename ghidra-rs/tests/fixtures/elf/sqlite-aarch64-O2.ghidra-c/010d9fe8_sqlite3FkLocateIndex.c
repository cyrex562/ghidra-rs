
undefined8
sqlite3FkLocateIndex(long *param_1,long param_2,undefined8 *param_3,long *param_4,ulong *param_5)

{
  undefined8 *puVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  usize uVar6;
  byte *pbVar7;
  long lVar8;
  ulong uVar9;
  undefined8 uVar10;
  byte *pbVar11;
  undefined4 *puVar12;
  undefined8 *puVar13;
  long lVar14;
  ulong uVar15;
  byte *pbVar16;
  undefined8 *puVar17;
  c_char *pcVar18;
  long lVar19;
  undefined4 uVar20;
  undefined8 uVar21;
  undefined4 uVar22;
  undefined4 uVar23;
  undefined4 uVar24;
  
  uVar4 = *(uint *)(param_3 + 5);
  pbVar16 = (byte *)param_3[9];
  if (uVar4 == 1) {
    if (-1 < (long)*(short *)(param_2 + 0x34)) {
      if (pbVar16 == (byte *)0x0) {
        return 0;
      }
      pbVar7 = *(byte **)(*(long *)(param_2 + 8) + (long)*(short *)(param_2 + 0x34) * 0x10);
      pbVar11 = pbVar16;
      do {
        bVar2 = *pbVar7;
        if (bVar2 == *pbVar11) {
          if (bVar2 == 0) {
            return 0;
          }
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar11]) break;
        pbVar7 = pbVar7 + 1;
        pbVar11 = pbVar11 + 1;
      } while( true );
    }
  }
  else if (param_5 != (ulong *)0x0) {
    puVar17 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,(long)(int)uVar4 << 2);
    if (puVar17 == (undefined8 *)0x0) {
      return 1;
    }
    *param_5 = (ulong)puVar17;
    lVar19 = *(long *)(param_2 + 0x10);
    goto joined_r0x010da0b4;
  }
  puVar17 = (undefined8 *)0x0;
  lVar19 = *(long *)(param_2 + 0x10);
joined_r0x010da0b4:
  if (lVar19 != 0) {
    puVar13 = param_3 + 8;
    do {
      uVar15 = (ulong)uVar4;
      if (((uVar4 == *(ushort *)(lVar19 + 0x5e)) && (*(char *)(lVar19 + 0x62) != '\0')) &&
         (*(long *)(lVar19 + 0x48) == 0)) {
        if (pbVar16 == (byte *)0x0) {
          if ((*(ushort *)(lVar19 + 99) & 3) == 2) {
            if ((puVar17 != (undefined8 *)0x0) && (0 < (int)uVar4)) {
              if ((uVar4 < 0xd) ||
                 ((puVar17 < (undefined8 *)((long)param_3 + uVar15 * 0x10 + 0x34) &&
                  (puVar13 < (undefined8 *)((long)puVar17 + uVar15 * 4))))) {
                lVar14 = 0;
              }
              else {
                puVar13 = puVar17 + 2;
                uVar9 = 8;
                if ((uVar4 & 7) != 0) {
                  uVar9 = uVar15 & 7;
                }
                lVar14 = uVar15 - uVar9;
                lVar8 = lVar14;
                puVar1 = param_3;
                do {
                  uVar10 = puVar1[8];
                  uVar21 = puVar1[0x10];
                  lVar8 = lVar8 + -8;
                  uVar20 = *(undefined4 *)(puVar1 + 10);
                  uVar22 = *(undefined4 *)(puVar1 + 0x12);
                  uVar23 = *(undefined4 *)(puVar1 + 0x14);
                  uVar24 = *(undefined4 *)(puVar1 + 0x16);
                  puVar13[-1] = CONCAT44(*(undefined4 *)(puVar1 + 0xe),*(undefined4 *)(puVar1 + 0xc)
                                        );
                  puVar13[-2] = CONCAT44(uVar20,(int)uVar10);
                  puVar13[1] = CONCAT44(uVar24,uVar23);
                  *puVar13 = CONCAT44(uVar22,(int)uVar21);
                  puVar13 = puVar13 + 4;
                  puVar1 = puVar1 + 0x10;
                } while (lVar8 != 0);
              }
              lVar8 = uVar15 - lVar14;
              puVar12 = (undefined4 *)((long)puVar17 + lVar14 * 4);
              puVar17 = param_3 + lVar14 * 2 + 8;
              do {
                lVar8 = lVar8 + -1;
                *puVar12 = *(undefined4 *)puVar17;
                puVar12 = puVar12 + 1;
                puVar17 = puVar17 + 2;
              } while (lVar8 != 0);
            }
LAB_010da438:
            *param_4 = lVar19;
            return 0;
          }
        }
        else {
          if ((int)uVar4 < 1) {
            uVar15 = 0;
          }
          else {
            lVar14 = *(long *)(lVar19 + 8);
            uVar15 = 0;
LAB_010da138:
            lVar8 = (long)*(short *)(lVar14 + uVar15 * 2);
            if (-1 < lVar8) {
              puVar1 = (undefined8 *)(*(long *)(param_2 + 8) + lVar8 * 0x10);
              uVar3 = *(ushort *)((long)puVar1 + 0xe);
              if ((uVar3 >> 9 & 1) == 0) {
                pbVar7 = (byte *)0x0;
              }
              else {
                pcVar18 = (c_char *)*puVar1;
                uVar6 = strlen(pcVar18);
                pcVar18 = pcVar18 + uVar6;
                if ((uVar3 >> 2 & 1) != 0) {
                  uVar6 = strlen(pcVar18 + 1);
                  pcVar18 = pcVar18 + uVar6 + 1;
                }
                pbVar7 = pcVar18 + 1;
              }
              pbVar11 = (byte *)"BINARY";
              if (pbVar7 != (byte *)0x0) {
                pbVar11 = pbVar7;
              }
              pbVar7 = *(byte **)(*(long *)(lVar19 + 0x40) + uVar15 * 8);
              do {
                bVar2 = *pbVar7;
                if (bVar2 == *pbVar11) {
                  if (bVar2 == 0) goto code_r0x010da1f0;
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar11]) break;
                pbVar7 = pbVar7 + 1;
                pbVar11 = pbVar11 + 1;
              } while( true );
            }
          }
LAB_010da270:
          if ((uint)uVar15 == uVar4) goto LAB_010da438;
        }
      }
      lVar19 = *(long *)(lVar19 + 0x28);
    } while (lVar19 != 0);
  }
  if (*(char *)((long)param_1 + 199) == '\0') {
    sqlite3ErrorMsg(param_1,"foreign key mismatch - \"%w\" referencing \"%w\"",
                    *(undefined8 *)*param_3,param_3[2]);
  }
  if (puVar17 == (undefined8 *)0x0) {
    return 1;
  }
  lVar19 = *param_1;
  if (lVar19 != 0) {
    if (*(long *)(lVar19 + 0x2f8) != 0) {
      measureAllocationSize(lVar19,puVar17);
      return 1;
    }
    if (puVar17 < *(undefined8 **)(lVar19 + 0x1e8)) {
      if (*(undefined8 **)(lVar19 + 0x1d8) <= puVar17) {
        uVar10 = *(undefined8 *)(lVar19 + 0x1d0);
        *(undefined8 **)(lVar19 + 0x1d0) = puVar17;
        *puVar17 = uVar10;
        return 1;
      }
      if (*(undefined8 **)(lVar19 + 0x1e0) <= puVar17) {
        uVar10 = *(undefined8 *)(lVar19 + 0x1c0);
        *(undefined8 **)(lVar19 + 0x1c0) = puVar17;
        *puVar17 = uVar10;
        return 1;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar5 = (*DAT_01118580)(puVar17);
    sqlite3Stat = sqlite3Stat - iVar5;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar17);
  return 1;
code_r0x010da1f0:
  uVar9 = 0;
LAB_010da1f8:
  pbVar7 = (byte *)(puVar13 + uVar9 * 2)[1];
  pbVar11 = (byte *)*puVar1;
  do {
    bVar2 = *pbVar7;
    if (bVar2 == *pbVar11) {
      if (bVar2 == 0) {
        if (puVar17 != (undefined8 *)0x0) {
          *(undefined4 *)((long)puVar17 + uVar15 * 4) = *(undefined4 *)(puVar13 + uVar9 * 2);
        }
        if (uVar4 == (uint)uVar9) goto LAB_010da270;
        uVar15 = uVar15 + 1;
        if (uVar15 != uVar4) goto LAB_010da138;
        goto LAB_010da438;
      }
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar11]) break;
    pbVar7 = pbVar7 + 1;
    pbVar11 = pbVar11 + 1;
  } while( true );
  uVar9 = uVar9 + 1;
  if (uVar9 == uVar4) goto LAB_010da270;
  goto LAB_010da1f8;
}

