
void sqlite3AlterDropColumn(long *param_1,long param_2,undefined8 *param_3)

{
  byte bVar1;
  char *pcVar2;
  int iVar3;
  int iVar4;
  ushort uVar5;
  int iVar6;
  bool bVar7;
  int iVar8;
  int iVar9;
  undefined8 *puVar10;
  ____u8 dest;
  long *plVar11;
  char *pcVar12;
  short sVar13;
  undefined8 uVar14;
  char cVar15;
  int iVar16;
  long *plVar17;
  undefined1 *puVar18;
  long lVar19;
  ulong uVar20;
  byte bVar21;
  byte *pbVar22;
  ulong uVar23;
  long lVar24;
  long lVar25;
  uint uVar26;
  ulong uVar27;
  ____const_u8 src;
  uint uVar28;
  uint uVar29;
  
  lVar25 = *param_1;
  if (*(char *)(lVar25 + 99) == '\0') {
    if (*(long *)(param_2 + 8) == 0) {
      puVar10 = (undefined8 *)(param_2 + 0x10);
    }
    else {
      lVar19 = -0x100000000;
      plVar11 = (long *)(*(long *)(lVar25 + 0x20) + 0x18);
      do {
        lVar24 = *plVar11;
        lVar19 = lVar19 + 0x100000000;
        plVar11 = plVar11 + 4;
      } while (lVar24 != *(long *)(param_2 + 8));
      puVar10 = (undefined8 *)(*(long *)(lVar25 + 0x20) + (lVar19 >> 0x1b));
    }
    puVar10 = (undefined8 *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar10);
    if ((puVar10 != (undefined8 *)0x0) && (iVar8 = isAlterableTable(param_1,puVar10), iVar8 == 0)) {
      pcVar12 = "view";
      if (*(char *)((long)puVar10 + 0x3f) != '\x02') {
        pcVar12 = (char *)0x0;
      }
      pcVar2 = "virtual table";
      if (*(char *)((long)puVar10 + 0x3f) != '\x01') {
        pcVar2 = pcVar12;
      }
      if (pcVar2 == (char *)0x0) {
        if ((param_3 != (undefined8 *)0x0) &&
           (src = (____const_u8)*param_3, src != (____const_u8)0x0)) {
          uVar27 = (ulong)*(uint *)(param_3 + 1);
          dest = (____u8)sqlite3DbMallocRawNN(lVar25,uVar27 + 1);
          if (dest != (____u8)0x0) {
            memcpyFast(dest,src,uVar27);
            dest[uVar27] = 0;
            bVar21 = *dest;
            uVar27 = (ulong)bVar21;
            if ((char)sqlite3CtypeMap[uVar27] < '\0') {
              uVar27 = 0;
              bVar1 = 0x5d;
              if (bVar21 != 0x5b) {
                bVar1 = bVar21;
              }
              uVar20 = 1;
              while( true ) {
                bVar21 = dest[(int)uVar20];
                if ((dest[(int)uVar20] == bVar1) &&
                   (uVar20 = (long)(int)uVar20 + 1, bVar21 = bVar1, dest[uVar20] != bVar1)) break;
                dest[uVar27] = bVar21;
                uVar27 = uVar27 + 1;
                uVar20 = (ulong)((int)uVar20 + 1);
              }
              dest[uVar27 & 0xffffffff] = 0;
              uVar27 = (ulong)*dest;
            }
            cVar15 = '\0';
            if ((int)uVar27 != 0) {
              pbVar22 = dest;
              do {
                pbVar22 = pbVar22 + 1;
                pcVar12 = sqlite3UpperToLower + uVar27;
                uVar27 = (ulong)*pbVar22;
                cVar15 = *pcVar12 + cVar15;
              } while (*pbVar22 != 0);
            }
            sVar13 = *(short *)((long)puVar10 + 0x36);
            if (0 < sVar13) {
              uVar26 = 0;
              plVar11 = (long *)puVar10[1];
              do {
                if (*(char *)((long)plVar11 + 0xb) == cVar15) {
                  lVar19 = 0;
LAB_0109caac:
                  bVar21 = *(byte *)(*plVar11 + lVar19);
                  if (bVar21 != dest[lVar19]) {
                    if (sqlite3UpperToLower[bVar21] == sqlite3UpperToLower[dest[lVar19]])
                    goto LAB_0109caa8;
                    goto LAB_0109ca70;
                  }
                  if (bVar21 != 0) goto LAB_0109caa8;
                  uVar5 = *(ushort *)((long)puVar10[1] + (ulong)uVar26 * 0x10 + 0xe);
                  if ((uVar5 & 9) != 0) {
                    pcVar12 = "UNIQUE";
                    if ((uVar5 & 1) != 0) {
                      pcVar12 = "PRIMARY KEY";
                    }
                    sqlite3ErrorMsg(param_1,"cannot drop %s column: \"%s\"",pcVar12,dest);
                    goto LAB_0109cb18;
                  }
                  if ((int)sVar13 == 1) {
                    pcVar12 = "cannot drop column \"%s\": no other columns exist";
                    goto LAB_0109cb0c;
                  }
                  if (puVar10[0xc] == 0) {
                    uVar27 = 0xffff8000;
                  }
                  else {
                    uVar27 = 0xffffffff;
                    plVar11 = (long *)(*(long *)(lVar25 + 0x20) + 0x18);
                    do {
                      lVar19 = *plVar11;
                      uVar27 = (ulong)((int)uVar27 + 1);
                      plVar11 = plVar11 + 4;
                    } while (lVar19 != puVar10[0xc]);
                  }
                  bVar7 = (int)uVar27 == 1;
                  uVar14 = *(undefined8 *)
                            (*(long *)(lVar25 + 0x20) +
                            (-(uVar27 >> 0x1f) & 0xffffffe000000000 | uVar27 << 5));
                  renameTestSchema(param_1,uVar14,bVar7,"",0);
                  renameFixQuotes(param_1,uVar14,bVar7);
                  sqlite3NestedParse(param_1,
                                     "UPDATE \"%w\".sqlite_master SET sql = sqlite_drop_column(%d, sql, %d) WHERE (type==\'table\' AND tbl_name=%Q COLLATE nocase)"
                                     ,uVar14,uVar27,uVar26,*puVar10);
                  renameReloadSchema(param_1,uVar27,2);
                  renameTestSchema(param_1,uVar14,bVar7,"after drop column",1);
                  if (((int)param_1[6] == 0) &&
                     ((*(ushort *)(puVar10[1] + (ulong)uVar26 * 0x10 + 0xe) >> 5 & 1) == 0)) {
                    plVar11 = (long *)sqlite3GetVdbe(param_1);
                    iVar3 = *(int *)((long)param_1 + 0x34);
                    *(int *)((long)param_1 + 0x34) = iVar3 + 1;
                    sqlite3OpenTable(param_1,iVar3,uVar27,puVar10,0x65);
                    iVar9 = sqlite3VdbeAddOp1(plVar11,0x26,iVar3);
                    iVar4 = (int)param_1[7];
                    iVar8 = iVar4 + 1;
                    *(int *)(param_1 + 7) = iVar8;
                    if (*(char *)(puVar10 + 6) < '\0') {
                      plVar17 = puVar10 + 2;
                      do {
                        lVar19 = *plVar17;
                        plVar17 = (long *)(lVar19 + 0x28);
                      } while ((*(ushort *)(lVar19 + 99) & 3) != 2);
                      sVar13 = *(short *)(lVar19 + 0x5e);
                      iVar16 = iVar8 + (uint)*(ushort *)(lVar19 + 0x60);
                      *(int *)(param_1 + 7) = iVar16;
                      if (sVar13 == 0) {
                        uVar28 = 0;
                      }
                      else {
                        uVar29 = 0;
                        do {
                          sqlite3VdbeAddOp3(plVar11,0x5c,iVar3,uVar29,iVar4 + 2 + uVar29);
                          uVar28 = (uint)*(ushort *)(lVar19 + 0x5e);
                          uVar29 = uVar29 + 1;
                        } while (uVar29 < *(ushort *)(lVar19 + 0x5e));
                        iVar16 = (int)param_1[7];
                      }
                      sVar13 = *(short *)((long)puVar10 + 0x36);
                    }
                    else {
                      sqlite3VdbeAddOp2(plVar11,0x85,iVar3,iVar4 + 1);
                      sVar13 = *(short *)((long)puVar10 + 0x36);
                      uVar28 = 0;
                      lVar19 = 0;
                      iVar16 = (int)param_1[7] + (int)sVar13;
                    }
                    iVar16 = iVar16 + 1;
                    *(int *)(param_1 + 7) = iVar16;
                    if (0 < sVar13) {
                      uVar27 = 0;
                      do {
                        if ((uVar27 != uVar26) &&
                           ((*(ushort *)(puVar10[1] + uVar27 * 0x10 + 0xe) >> 5 & 1) == 0)) {
                          if (lVar19 == 0) {
                            iVar6 = iVar4 + 2 + uVar28;
LAB_0109cec4:
                            if (uVar27 == (long)*(short *)((long)puVar10 + 0x34)) {
                              sqlite3VdbeAddOp2(plVar11,0x49,0,iVar6);
                            }
                            else {
                              sqlite3ExprCodeGetColumnOfTable
                                        (plVar11,puVar10,iVar3,uVar27 & 0xffffffff,iVar6);
                            }
                            sVar13 = *(short *)((long)puVar10 + 0x36);
                            uVar28 = uVar28 + 1;
                          }
                          else {
                            uVar20 = (ulong)*(ushort *)(lVar19 + 0x60);
                            if (uVar20 != 0) {
                              uVar23 = 0;
                              do {
                                if ((uint)*(ushort *)(*(long *)(lVar19 + 8) + uVar23 * 2) ==
                                    ((uint)uVar27 & 0xffff)) goto LAB_0109ce74;
                                uVar23 = uVar23 + 1;
                              } while (uVar20 != uVar23);
                              uVar23 = 0xffff;
LAB_0109ce74:
                              iVar6 = (int)(short)uVar23;
                              uVar23 = 0;
                              do {
                                if ((uint)*(ushort *)(*(long *)(lVar19 + 8) + uVar23 * 2) ==
                                    (uVar26 & 0xffff)) goto LAB_0109ce98;
                                uVar23 = uVar23 + 1;
                              } while (uVar20 != uVar23);
                              uVar23 = 0xffff;
LAB_0109ce98:
                              if ((int)(uint)*(ushort *)(lVar19 + 0x5e) <= iVar6) {
                                iVar6 = (iVar4 + 2 + iVar6) - (uint)((short)uVar23 < iVar6);
                                goto LAB_0109cec4;
                              }
                            }
                          }
                        }
                        uVar27 = uVar27 + 1;
                      } while ((long)uVar27 < (long)sVar13);
                    }
                    if (uVar28 == 0) {
                      *(int *)(param_1 + 7) = (int)param_1[7] + 1;
                      sqlite3VdbeAddOp2(plVar11,0x49,0,iVar4 + 2);
                      uVar28 = 1;
                    }
                    sqlite3VdbeAddOp3(plVar11,0x5f,iVar4 + 2,uVar28,iVar16);
                    if (lVar19 == 0) {
                      sqlite3VdbeAddOp3(plVar11,0x7e,iVar3,iVar16,iVar8);
                    }
                    else {
                      sqlite3VdbeAddOp4Int
                                (plVar11,0x88,iVar3,iVar16,iVar4 + 2,*(undefined2 *)(lVar19 + 0x5e))
                      ;
                    }
                    if (0 < (int)*(uint *)(plVar11 + 0x13)) {
                      *(undefined2 *)
                       (plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18 + -0x16) = 2;
                    }
                    sqlite3VdbeAddOp2(plVar11,5,iVar3,iVar9 + 1);
                    if (*(char *)(*plVar11 + 99) == '\0') {
                      iVar8 = (int)plVar11[0x13] + -1;
                      if (-1 < iVar9) {
                        iVar8 = iVar9;
                      }
                      puVar18 = (undefined1 *)(plVar11[0x12] + (long)iVar8 * 0x18);
                    }
                    else {
                      puVar18 = &sqlite3VdbeGetOp_dummy;
                    }
                    *(int *)(puVar18 + 8) = (int)plVar11[0x13];
                  }
                  goto LAB_0109cb18;
                }
LAB_0109ca70:
                uVar26 = uVar26 + 1;
                plVar11 = plVar11 + 2;
              } while (uVar26 != (int)sVar13);
            }
            pcVar12 = "no such column: \"%s\"";
LAB_0109cb0c:
            sqlite3ErrorMsg(param_1,pcVar12,dest);
LAB_0109cb18:
            if (*(long *)(lVar25 + 0x2f8) == 0) {
              if (dest < *(____u8 *)(lVar25 + 0x1e8)) {
                if (*(____u8 *)(lVar25 + 0x1d8) <= dest) {
                  uVar14 = *(undefined8 *)(lVar25 + 0x1d0);
                  *(____u8 *)(lVar25 + 0x1d0) = dest;
                  *(undefined8 *)dest = uVar14;
                  goto LAB_0109c8b0;
                }
                if (*(____u8 *)(lVar25 + 0x1e0) <= dest) {
                  uVar14 = *(undefined8 *)(lVar25 + 0x1c0);
                  *(____u8 *)(lVar25 + 0x1c0) = dest;
                  *(undefined8 *)dest = uVar14;
                  goto LAB_0109c8b0;
                }
              }
              if (sqlite3Config != 0) {
                iVar8 = (*DAT_01118580)(dest);
                sqlite3Stat = sqlite3Stat - iVar8;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(dest);
            }
            else {
              measureAllocationSize(lVar25,dest);
            }
          }
        }
      }
      else {
        sqlite3ErrorMsg(param_1,"cannot %s %s \"%s\"","drop column from",pcVar2,*puVar10);
      }
    }
  }
LAB_0109c8b0:
  sqlite3SrcListDelete(lVar25,param_2);
  return;
LAB_0109caa8:
  lVar19 = lVar19 + 1;
  goto LAB_0109caac;
}

