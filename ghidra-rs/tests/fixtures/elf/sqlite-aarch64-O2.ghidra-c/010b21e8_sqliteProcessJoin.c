
undefined8 sqliteProcessJoin(undefined8 param_1,long param_2)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  short sVar4;
  byte bVar5;
  bool bVar6;
  undefined8 uVar7;
  ulong uVar8;
  long lVar9;
  int iVar10;
  int iVar11;
  short sVar12;
  byte *pbVar13;
  char cVar14;
  long *plVar15;
  ulong uVar16;
  undefined8 *puVar17;
  byte *pbVar18;
  undefined8 *puVar19;
  long lVar20;
  byte *pbVar21;
  int *piVar22;
  long lVar23;
  ulong uVar24;
  long *plVar25;
  ulong uVar26;
  int *piVar27;
  int *piVar28;
  
  piVar22 = *(int **)(param_2 + 0x28);
  if (1 < *piVar22) {
    uVar26 = 0;
    piVar27 = piVar22 + 0x1e;
    piVar28 = piVar22 + 2;
    do {
      if ((*(long *)(piVar28 + 8) != 0) && (lVar23 = *(long *)(piVar27 + 8), lVar23 != 0)) {
        bVar2 = *(byte *)(piVar27 + 0xf);
        bVar5 = bVar2 >> 5 & 1;
        if ((bVar2 >> 2 & 1) != 0) {
          if ((*(long *)(piVar27 + 0x12) != 0) || (*(long *)(piVar27 + 0x14) != 0)) {
            sqlite3ErrorMsg(param_1,"a NATURAL join may not have an ON or USING clause",0);
            return 1;
          }
          sVar12 = *(short *)(lVar23 + 0x36);
          if (0 < sVar12) {
            uVar24 = 0;
            do {
              puVar17 = (undefined8 *)(*(long *)(lVar23 + 8) + uVar24 * 0x10);
              if ((*(ushort *)((long)puVar17 + 0xe) >> 1 & 1) == 0) {
                pbVar13 = (byte *)*puVar17;
                uVar8 = 0;
                do {
                  if ((pbVar13 == (byte *)0x0) || (bVar3 = *pbVar13, bVar3 == 0)) {
                    cVar14 = '\0';
                  }
                  else {
                    cVar14 = '\0';
                    pbVar18 = pbVar13;
                    do {
                      pbVar18 = pbVar18 + 1;
                      uVar16 = (ulong)bVar3;
                      bVar3 = *pbVar18;
                      cVar14 = sqlite3UpperToLower[uVar16] + cVar14;
                    } while (bVar3 != 0);
                  }
                  sVar4 = *(short *)(*(long *)(piVar22 + uVar8 * 0x1c + 10) + 0x36);
                  if (0 < sVar4) {
                    puVar19 = *(undefined8 **)(*(long *)(piVar22 + uVar8 * 0x1c + 10) + 8);
                    uVar16 = 0;
                    puVar17 = puVar19;
                    do {
                      if (*(char *)((long)puVar17 + 0xb) == cVar14) {
                        pbVar18 = (byte *)*puVar17;
                        pbVar21 = pbVar13;
                        do {
                          bVar3 = *pbVar18;
                          if (bVar3 == *pbVar21) {
                            if (bVar3 == 0) {
                              if ((*(ushort *)((long)puVar19 + uVar16 * 0x10 + 0xe) >> 1 & 1) != 0)
                              goto LAB_010b22e4;
                              addWhereTerm(param_1,piVar22,uVar8,uVar16,(int)uVar26 + 1,
                                           uVar24 & 0xffffffff,bVar5,param_2 + 0x30);
                              sVar12 = *(short *)(lVar23 + 0x36);
                              goto LAB_010b22bc;
                            }
                          }
                          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar21])
                          break;
                          pbVar18 = pbVar18 + 1;
                          pbVar21 = pbVar21 + 1;
                        } while( true );
                      }
                      uVar1 = (int)uVar16 + 1;
                      uVar16 = (ulong)uVar1;
                      puVar17 = puVar17 + 2;
                    } while (uVar1 != (int)sVar4);
                  }
LAB_010b22e4:
                  bVar6 = uVar8 != uVar26;
                  uVar8 = uVar8 + 1;
                } while (bVar6);
              }
LAB_010b22bc:
              uVar24 = uVar24 + 1;
            } while ((long)uVar24 < (long)sVar12);
          }
        }
        lVar9 = *(long *)(piVar27 + 0x12);
        if (lVar9 != 0) {
          if (*(long *)(piVar27 + 0x14) != 0) {
            sqlite3ErrorMsg(param_1,"cannot have both ON and USING clauses in the same join");
            return 1;
          }
          if ((bVar2 >> 5 & 1) != 0) {
            sqlite3SetJoinExpr(lVar9,piVar27[0x10]);
            lVar9 = *(long *)(piVar27 + 0x12);
          }
          uVar7 = sqlite3ExprAnd(param_1,*(undefined8 *)(param_2 + 0x30),lVar9);
          piVar27[0x12] = 0;
          piVar27[0x13] = 0;
          *(undefined8 *)(param_2 + 0x30) = uVar7;
        }
        plVar25 = *(long **)(piVar27 + 0x14);
        if ((plVar25 != (long *)0x0) && (0 < (int)plVar25[1])) {
          lVar9 = 0;
LAB_010b2424:
          pbVar13 = *(byte **)(*plVar25 + lVar9 * 0x10);
          if ((pbVar13 == (byte *)0x0) || (bVar2 = *pbVar13, bVar2 == 0)) {
            cVar14 = '\0';
          }
          else {
            cVar14 = '\0';
            pbVar18 = pbVar13;
            do {
              pbVar18 = pbVar18 + 1;
              uVar24 = (ulong)bVar2;
              bVar2 = *pbVar18;
              cVar14 = sqlite3UpperToLower[uVar24] + cVar14;
            } while (bVar2 != 0);
          }
          if (0 < *(short *)(lVar23 + 0x36)) {
            plVar15 = *(long **)(lVar23 + 8);
            iVar11 = 0;
            do {
              if (*(char *)((long)plVar15 + 0xb) == cVar14) {
                lVar20 = 0;
                do {
                  bVar2 = *(byte *)(*plVar15 + lVar20);
                  if (bVar2 == pbVar13[lVar20]) {
                    if (bVar2 == 0) {
                      uVar24 = 0;
                      do {
                        if ((pbVar13 == (byte *)0x0) || (bVar2 = *pbVar13, bVar2 == 0)) {
                          cVar14 = '\0';
                        }
                        else {
                          cVar14 = '\0';
                          pbVar18 = pbVar13;
                          do {
                            pbVar18 = pbVar18 + 1;
                            uVar8 = (ulong)bVar2;
                            bVar2 = *pbVar18;
                            cVar14 = sqlite3UpperToLower[uVar8] + cVar14;
                          } while (bVar2 != 0);
                        }
                        sVar12 = *(short *)(*(long *)(piVar22 + uVar24 * 0x1c + 10) + 0x36);
                        if (0 < sVar12) {
                          puVar17 = *(undefined8 **)(*(long *)(piVar22 + uVar24 * 0x1c + 10) + 8);
                          iVar10 = 0;
                          do {
                            if (*(char *)((long)puVar17 + 0xb) == cVar14) {
                              pbVar18 = (byte *)*puVar17;
                              pbVar21 = pbVar13;
                              do {
                                bVar2 = *pbVar18;
                                if (bVar2 == *pbVar21) {
                                  if (bVar2 == 0) {
                                    addWhereTerm(param_1,piVar22,uVar24 & 0xffffffff,iVar10,
                                                 (int)uVar26 + 1,iVar11,bVar5,param_2 + 0x30);
                                    lVar9 = lVar9 + 1;
                                    if ((int)plVar25[1] <= lVar9) goto LAB_010b223c;
                                    goto LAB_010b2424;
                                  }
                                }
                                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar21]
                                        ) break;
                                pbVar18 = pbVar18 + 1;
                                pbVar21 = pbVar21 + 1;
                              } while( true );
                            }
                            iVar10 = iVar10 + 1;
                            puVar17 = puVar17 + 2;
                          } while (iVar10 != sVar12);
                        }
                        bVar6 = uVar24 != uVar26;
                        uVar24 = uVar24 + 1;
                      } while (bVar6);
                      goto LAB_010b2578;
                    }
                  }
                  else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[pbVar13[lVar20]])
                  break;
                  lVar20 = lVar20 + 1;
                } while( true );
              }
              iVar11 = iVar11 + 1;
              plVar15 = plVar15 + 2;
            } while (iVar11 != *(short *)(lVar23 + 0x36));
          }
LAB_010b2578:
          sqlite3ErrorMsg(param_1,"cannot join using column %s - column not present in both tables")
          ;
          return 1;
        }
      }
LAB_010b223c:
      uVar26 = uVar26 + 1;
      piVar27 = piVar27 + 0x1c;
      piVar28 = piVar28 + 0x1c;
    } while ((long)uVar26 < (long)*piVar22 + -1);
  }
  return 0;
}

