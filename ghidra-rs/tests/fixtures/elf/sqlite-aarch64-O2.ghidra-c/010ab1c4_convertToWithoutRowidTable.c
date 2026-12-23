
void convertToWithoutRowidTable(long *param_1,long param_2)

{
  ____u8 puVar1;
  byte bVar2;
  undefined1 uVar3;
  ushort uVar4;
  usize uVar5;
  undefined8 *puVar6;
  ____u8 puVar7;
  short sVar8;
  uint uVar9;
  undefined1 *puVar10;
  ulong uVar11;
  long lVar12;
  long lVar13;
  uint uVar14;
  long lVar15;
  short *psVar16;
  ushort *puVar17;
  long lVar18;
  short *psVar19;
  int iVar20;
  long lVar21;
  ulong uVar22;
  byte *pbVar23;
  byte *pbVar24;
  long lVar25;
  c_char *s;
  ulong uVar26;
  long *plVar27;
  
  lVar25 = *param_1;
  plVar27 = (long *)param_1[2];
  if ((*(byte *)(lVar25 + 0xc6) >> 1 & 1) == 0) {
    sVar8 = *(short *)(param_2 + 0x36);
    if (0 < sVar8) {
      lVar12 = 0;
      lVar15 = 0;
      do {
        lVar13 = *(long *)(param_2 + 8) + lVar12;
        if (((*(ushort *)(lVar13 + 0xe) & 1) != 0) && ((*(byte *)(lVar13 + 8) & 0xf) == 0)) {
          *(byte *)(lVar13 + 8) = *(byte *)(lVar13 + 8) | 2;
          sVar8 = *(short *)(param_2 + 0x36);
        }
        lVar15 = lVar15 + 1;
        lVar12 = lVar12 + 0x10;
      } while (lVar15 < sVar8);
    }
    *(uint *)(param_2 + 0x30) = *(uint *)(param_2 + 0x30) | 0x800;
  }
  iVar20 = (int)param_1[0x16];
  if (iVar20 != 0) {
    if (iVar20 < 0) {
      iVar20 = (int)plVar27[0x13] + -1;
    }
    if (*(char *)(*plVar27 + 99) == '\0') {
      puVar10 = (undefined1 *)(plVar27[0x12] + (long)iVar20 * 0x18);
    }
    else {
      puVar10 = &sqlite3VdbeGetOp_dummy;
    }
    *(undefined4 *)(puVar10 + 0xc) = 2;
  }
  lVar15 = (long)*(short *)(param_2 + 0x34);
  if (lVar15 < 0) {
    for (lVar15 = *(long *)(param_2 + 0x10); (lVar15 != 0 && ((*(ushort *)(lVar15 + 99) & 3) != 2));
        lVar15 = *(long *)(lVar15 + 0x28)) {
    }
    uVar26 = (ulong)*(ushort *)(lVar15 + 0x5e);
    if (*(ushort *)(lVar15 + 0x5e) < 2) {
      uVar9 = 1;
    }
    else {
      lVar12 = *(long *)(lVar15 + 8);
      uVar11 = 1;
      uVar9 = 1;
      do {
        if (0 < (int)uVar9) {
          uVar22 = 0;
          do {
            if (*(short *)(lVar12 + uVar22 * 2) == *(short *)(lVar12 + uVar11 * 2)) {
              pbVar23 = *(byte **)(*(long *)(lVar15 + 0x40) + uVar22 * 8);
              pbVar24 = *(byte **)(*(long *)(lVar15 + 0x40) + uVar11 * 8);
              do {
                bVar2 = *pbVar23;
                if (bVar2 == *pbVar24) {
                  if (bVar2 == 0) {
                    *(short *)(lVar15 + 0x60) = *(short *)(lVar15 + 0x60) + -1;
                    goto LAB_010ab338;
                  }
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar24]) break;
                pbVar23 = pbVar23 + 1;
                pbVar24 = pbVar24 + 1;
              } while( true );
            }
            uVar22 = uVar22 + 1;
          } while (uVar22 != uVar9);
        }
        *(undefined8 *)(*(long *)(lVar15 + 0x40) + (long)(int)uVar9 * 8) =
             *(undefined8 *)(*(long *)(lVar15 + 0x40) + uVar11 * 8);
        *(undefined1 *)(*(long *)(lVar15 + 0x38) + (long)(int)uVar9) =
             *(undefined1 *)(*(long *)(lVar15 + 0x38) + uVar11);
        lVar12 = *(long *)(lVar15 + 8);
        *(undefined2 *)(lVar12 + (long)(int)uVar9 * 2) = *(undefined2 *)(lVar12 + uVar11 * 2);
        uVar9 = uVar9 + 1;
        uVar26 = (ulong)*(ushort *)(lVar15 + 0x5e);
LAB_010ab338:
        uVar11 = uVar11 + 1;
      } while (uVar11 < uVar26);
    }
    *(short *)(lVar15 + 0x5e) = (short)uVar9;
LAB_010ab424:
    uVar4 = *(ushort *)(lVar15 + 99);
    *(ushort *)(lVar15 + 99) = uVar4 | 0x20;
    if ((*(byte *)(lVar25 + 0xc6) >> 1 & 1) == 0) {
      *(ushort *)(lVar15 + 99) = uVar4 | 0x28;
    }
    uVar4 = *(ushort *)(lVar15 + 0x5e);
    uVar26 = (ulong)uVar4;
    *(ushort *)(lVar15 + 0x60) = uVar4;
    if ((plVar27 != (long *)0x0) && (iVar20 = *(int *)(lVar15 + 0x58), iVar20 != 0)) {
      if (iVar20 < 0) {
        iVar20 = (int)plVar27[0x13] + -1;
      }
      if (*(char *)(*plVar27 + 99) == '\0') {
        puVar10 = (undefined1 *)(plVar27[0x12] + (long)iVar20 * 0x18);
      }
      else {
        puVar10 = &sqlite3VdbeGetOp_dummy;
      }
      *puVar10 = 0xb;
    }
    lVar12 = *(long *)(param_2 + 0x10);
    *(undefined4 *)(lVar15 + 0x58) = *(undefined4 *)(param_2 + 0x28);
    for (; lVar12 != 0; lVar12 = *(long *)(lVar12 + 0x28)) {
      if ((*(ushort *)(lVar12 + 99) & 3) != 2) {
        if (uVar4 != 0) {
          uVar11 = 0;
          iVar20 = 0;
          do {
            if (*(ushort *)(lVar12 + 0x5e) != 0) {
              uVar22 = 0;
              do {
                if (*(short *)(*(long *)(lVar12 + 8) + uVar22 * 2) ==
                    *(short *)(*(long *)(lVar15 + 8) + uVar11 * 2)) {
                  pbVar23 = *(byte **)(*(long *)(lVar12 + 0x40) + uVar22 * 8);
                  pbVar24 = *(byte **)(*(long *)(lVar15 + 0x40) + uVar11 * 8);
                  do {
                    bVar2 = *pbVar23;
                    if (bVar2 == *pbVar24) {
                      if (bVar2 == 0) goto LAB_010ab53c;
                    }
                    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar24]) break;
                    pbVar23 = pbVar23 + 1;
                    pbVar24 = pbVar24 + 1;
                  } while( true );
                }
                uVar22 = uVar22 + 1;
              } while (uVar22 != *(ushort *)(lVar12 + 0x5e));
            }
            iVar20 = iVar20 + 1;
LAB_010ab53c:
            uVar11 = uVar11 + 1;
          } while (uVar11 != uVar26);
          if (iVar20 != 0) {
            uVar9 = iVar20 + (uint)*(ushort *)(lVar12 + 0x5e);
            if ((int)(uint)*(ushort *)(lVar12 + 0x60) < (int)uVar9) {
              puVar7 = (____u8)sqlite3DbMallocRawNN(lVar25,(long)(int)(uVar9 * 0xd));
              if (puVar7 == (____u8)0x0) {
                return;
              }
              fastMemset(puVar7,0,(long)(int)(uVar9 * 0xd));
              memcpyFast(puVar7,*(____const_u8 *)(lVar12 + 0x40),
                         (ulong)*(ushort *)(lVar12 + 0x60) << 3);
              puVar1 = puVar7 + (ulong)uVar9 * 8;
              *(____u8 *)(lVar12 + 0x40) = puVar7;
              memcpyFast(puVar1,*(____const_u8 *)(lVar12 + 0x10),
                         (ulong)*(ushort *)(lVar12 + 0x5e) * 2 + 2);
              *(____u8 *)(lVar12 + 0x10) = puVar1;
              puVar1 = puVar1 + (ulong)uVar9 * 2;
              memcpyFast(puVar1,*(____const_u8 *)(lVar12 + 8),(ulong)*(ushort *)(lVar12 + 0x60) << 1
                        );
              *(____u8 *)(lVar12 + 8) = puVar1;
              memcpyFast(puVar1 + (ulong)uVar9 * 2,*(____const_u8 *)(lVar12 + 0x38),
                         (ulong)*(ushort *)(lVar12 + 0x60));
              *(____u8 *)(lVar12 + 0x38) = puVar1 + (ulong)uVar9 * 2;
              *(short *)(lVar12 + 0x60) = (short)uVar9;
              *(ushort *)(lVar12 + 99) = *(ushort *)(lVar12 + 99) | 0x10;
            }
            uVar9 = (uint)*(ushort *)(lVar12 + 0x5e);
            lVar13 = *(long *)(lVar12 + 8);
            uVar11 = 0;
            do {
              sVar8 = *(short *)(*(long *)(lVar15 + 8) + uVar11 * 2);
              if ((ulong)*(ushort *)(lVar12 + 0x5e) != 0) {
                uVar22 = 0;
                do {
                  if (*(short *)(lVar13 + uVar22 * 2) == sVar8) {
                    pbVar23 = *(byte **)(*(long *)(lVar12 + 0x40) + uVar22 * 8);
                    pbVar24 = *(byte **)(*(long *)(lVar15 + 0x40) + uVar11 * 8);
                    do {
                      bVar2 = *pbVar23;
                      if (bVar2 == *pbVar24) {
                        if (bVar2 == 0) goto LAB_010ab690;
                      }
                      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar24]) break;
                      pbVar23 = pbVar23 + 1;
                      pbVar24 = pbVar24 + 1;
                    } while( true );
                  }
                  uVar22 = uVar22 + 1;
                } while (uVar22 != *(ushort *)(lVar12 + 0x5e));
              }
              lVar18 = *(long *)(lVar15 + 0x40);
              lVar21 = *(long *)(lVar12 + 0x40);
              *(short *)(lVar13 + (long)(int)uVar9 * 2) = sVar8;
              *(undefined8 *)(lVar21 + (long)(int)uVar9 * 8) = *(undefined8 *)(lVar18 + uVar11 * 8);
              if (*(char *)(*(long *)(lVar15 + 0x38) + uVar11) != '\0') {
                *(ushort *)(lVar12 + 99) = *(ushort *)(lVar12 + 99) | 0x200;
              }
              uVar9 = uVar9 + 1;
LAB_010ab690:
              uVar11 = uVar11 + 1;
            } while (uVar11 != uVar26);
            goto LAB_010ab508;
          }
        }
        *(undefined2 *)(lVar12 + 0x60) = *(undefined2 *)(lVar12 + 0x5e);
      }
LAB_010ab508:
    }
    uVar11 = (ulong)*(short *)(param_2 + 0x36);
    if ((long)uVar11 < 1) {
      iVar20 = 0;
    }
    else {
      uVar22 = 0;
      iVar20 = 0;
      do {
        psVar16 = *(short **)(lVar15 + 8);
        uVar9 = (uint)uVar4;
        do {
          if ((int)uVar9 < 1) {
            if ((*(ushort *)(*(long *)(param_2 + 8) + uVar22 * 0x10 + 0xe) & 0x20) == 0) {
              iVar20 = iVar20 + 1;
            }
            break;
          }
          sVar8 = *psVar16;
          psVar16 = psVar16 + 1;
          uVar9 = uVar9 - 1;
        } while (uVar22 != (long)sVar8);
        uVar22 = uVar22 + 1;
      } while (uVar22 != uVar11);
    }
    uVar14 = (uint)*(ushort *)(lVar15 + 0x60);
    uVar9 = iVar20 + (uint)uVar4;
    if ((int)(uint)*(ushort *)(lVar15 + 0x60) < (int)uVar9) {
      uVar5 = (usize)(int)(uVar9 * 0xd);
      if (lVar25 == 0) {
        puVar7 = (____u8)sqlite3Malloc(uVar5);
      }
      else {
        puVar7 = (____u8)sqlite3DbMallocRawNN(lVar25,uVar5);
      }
      if (puVar7 == (____u8)0x0) {
        return;
      }
      fastMemset(puVar7,0,uVar5);
      memcpyFast(puVar7,*(____const_u8 *)(lVar15 + 0x40),(ulong)*(ushort *)(lVar15 + 0x60) << 3);
      puVar1 = puVar7 + (ulong)uVar9 * 8;
      *(____u8 *)(lVar15 + 0x40) = puVar7;
      memcpyFast(puVar1,*(____const_u8 *)(lVar15 + 0x10),(ulong)*(ushort *)(lVar15 + 0x5e) * 2 + 2);
      *(____u8 *)(lVar15 + 0x10) = puVar1;
      puVar1 = puVar1 + (ulong)uVar9 * 2;
      memcpyFast(puVar1,*(____const_u8 *)(lVar15 + 8),(ulong)*(ushort *)(lVar15 + 0x60) << 1);
      *(____u8 *)(lVar15 + 8) = puVar1;
      memcpyFast(puVar1 + (ulong)uVar9 * 2,*(____const_u8 *)(lVar15 + 0x38),
                 (ulong)*(ushort *)(lVar15 + 0x60));
      uVar14 = uVar9 & 0xffff;
      *(____u8 *)(lVar15 + 0x38) = puVar1 + (ulong)uVar9 * 2;
      *(short *)(lVar15 + 0x60) = (short)uVar9;
      *(ushort *)(lVar15 + 99) = *(ushort *)(lVar15 + 99) | 0x10;
      uVar11 = (ulong)*(ushort *)(param_2 + 0x36);
    }
    if (0 < (short)uVar11) {
      psVar16 = *(short **)(lVar15 + 8);
      lVar25 = 0;
      do {
        psVar19 = psVar16;
        uVar22 = uVar26;
        do {
          iVar20 = (int)uVar22;
          uVar22 = (ulong)(iVar20 - 1);
          if (iVar20 < 1) {
            if ((*(ushort *)(*(long *)(param_2 + 8) + lVar25 * 0x10 + 0xe) >> 5 & 1) == 0) {
              iVar20 = (int)uVar26;
              psVar16[iVar20] = (short)lVar25;
              uVar11 = (ulong)*(ushort *)(param_2 + 0x36);
              *(char **)(*(long *)(lVar15 + 0x40) + (long)iVar20 * 8) = "BINARY";
              uVar26 = (ulong)(iVar20 + 1);
            }
            break;
          }
          sVar8 = *psVar19;
          psVar19 = psVar19 + 1;
        } while (lVar25 != sVar8);
        lVar25 = lVar25 + 1;
      } while (lVar25 < (short)uVar11);
      uVar14 = (uint)*(ushort *)(lVar15 + 0x60);
    }
    if (uVar14 == 0) {
      uVar26 = 0xffffffffffffffff;
    }
    else {
      uVar26 = 0;
      puVar17 = (ushort *)(*(long *)(lVar15 + 8) + (ulong)uVar14 * 2);
      uVar11 = (ulong)uVar14 + 1;
      do {
        puVar17 = puVar17 + -1;
        uVar22 = (ulong)(short)*puVar17;
        if (((-1 < (long)uVar22) && (*puVar17 < 0x3f)) &&
           ((*(ushort *)(*(long *)(*(long *)(lVar15 + 0x18) + 8) + uVar22 * 0x10 + 0xe) >> 5 & 1) ==
            0)) {
          uVar26 = 1L << (uVar22 & 0x3f) | uVar26;
        }
        uVar11 = uVar11 - 1;
      } while (1 < uVar11);
      uVar26 = ~uVar26;
    }
    *(ulong *)(lVar15 + 0x68) = uVar26;
  }
  else {
    s = *(c_char **)(*(long *)(param_2 + 8) + lVar15 * 0x10);
    if (s == (c_char *)0x0) {
      uVar9 = 0;
    }
    else {
      uVar5 = strlen(s);
      uVar9 = (uint)uVar5 & 0x3fffffff;
    }
    puVar6 = (undefined8 *)sqlite3DbMallocRawNN(lVar25,uVar9 + 0x49);
    if (puVar6 != (undefined8 *)0x0) {
      puVar6[8] = 0;
      puVar6[1] = 0;
      *puVar6 = 0;
      puVar6[3] = 0;
      puVar6[2] = 0;
      *(undefined1 *)puVar6 = 0x3b;
      puVar6[5] = 0;
      puVar6[4] = 0;
      puVar6[7] = 0;
      puVar6[6] = 0;
      *(undefined2 *)((long)puVar6 + 0x32) = 0xffff;
      puVar6[1] = puVar6 + 9;
      if (uVar9 == 0) {
        uVar26 = 0;
      }
      else {
        uVar26 = (ulong)uVar9;
        memcpyFast((____u8)(puVar6 + 9),s,uVar26);
      }
      *(undefined1 *)((long)(puVar6 + 9) + uVar26) = 0;
      *(undefined4 *)(puVar6 + 5) = 1;
    }
    lVar15 = sqlite3ExprListAppendNew(*param_1,puVar6);
    if (lVar15 != 0) {
      if ((1 < *(byte *)((long)param_1 + 0x10c)) &&
         (puVar6 = (undefined8 *)param_1[0x31], puVar6 != (undefined8 *)0x0)) {
        do {
          if ((short *)*puVar6 == (short *)(param_2 + 0x34)) {
            *puVar6 = *(undefined8 *)(lVar15 + 8);
            break;
          }
          puVar6 = (undefined8 *)puVar6[3];
        } while (puVar6 != (undefined8 *)0x0);
      }
      uVar3 = *(undefined1 *)(param_2 + 0x3e);
      *(undefined1 *)(lVar15 + 0x18) = *(undefined1 *)((long)param_1 + 0x10a);
      *(undefined2 *)(param_2 + 0x34) = 0xffff;
      sqlite3CreateIndex(param_1,0,0,0,lVar15,uVar3,0,0,0,0,2);
      if ((*(char *)(lVar25 + 99) == '\0') && ((int)param_1[6] == 0)) {
        for (lVar15 = *(long *)(param_2 + 0x10);
            (lVar15 != 0 && ((*(ushort *)(lVar15 + 99) & 3) != 2));
            lVar15 = *(long *)(lVar15 + 0x28)) {
        }
        goto LAB_010ab424;
      }
    }
    *(uint *)(param_2 + 0x30) = *(uint *)(param_2 + 0x30) & 0xffffff7f;
  }
  return;
}

