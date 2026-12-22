
void sqlite3WhereEnd(long *param_1)

{
  char *pcVar1;
  undefined4 *puVar2;
  ushort uVar3;
  long *plVar4;
  long lVar5;
  long *plVar6;
  long lVar7;
  code *pcVar8;
  long lVar9;
  char cVar10;
  uint uVar11;
  long lVar12;
  long *plVar13;
  long lVar14;
  undefined1 *puVar15;
  long lVar16;
  byte *pbVar17;
  int iVar18;
  char *pcVar19;
  long *plVar20;
  uint uVar21;
  char cVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  ulong uVar26;
  uint uVar27;
  undefined4 *puVar28;
  
  plVar4 = (long *)*param_1;
  lVar5 = param_1[1];
  plVar6 = (long *)plVar4[2];
  lVar7 = *plVar4;
  lVar9 = plVar6[0x13];
  if (*(byte *)(param_1 + 8) != 0) {
    uVar27 = *(byte *)(param_1 + 8) - 1;
    plVar20 = param_1 + (ulong)uVar27 * 0xc + 0x6b;
LAB_0042ef3c:
    do {
      lVar14 = plVar20[10];
      if (*(char *)((long)plVar20 + 0x35) == -0x4d) {
        lVar12 = plVar6[3];
        if (*(int *)(lVar12 + 0x44) + *(int *)(lVar12 + 0x48) < 0) {
          resizeResolveLabel(lVar12,plVar6);
          lVar12 = plVar6[3];
        }
        else {
          *(int *)(*(long *)(lVar12 + 0x50) + (long)(int)~*(uint *)(plVar20 + 3) * 4) =
               (int)plVar6[0x13];
        }
      }
      else {
        uVar26 = 0;
        if ((((*(char *)((long)param_1 + 0x43) == '\x02') && (*(byte *)(param_1 + 8) - 1 == uVar27))
            && ((*(byte *)(lVar14 + 0x29) & 2) != 0)) &&
           (*(char *)(*(long *)(lVar14 + 0x20) + 99) < '\0')) {
          uVar3 = *(ushort *)(lVar14 + 0x1e);
          uVar26 = (ulong)uVar3;
          if (uVar3 != 0) {
            if (*(short *)(*(long *)(*(long *)(lVar14 + 0x20) + 0x10) + uVar26 * 2) < 0x24) {
              uVar26 = 0;
            }
            else {
              iVar24 = (int)plVar4[7] + 1;
              uVar11 = 0;
              do {
                uVar21 = uVar11;
                sqlite3VdbeAddOp3(plVar6,0x5c,(int)plVar20[1],uVar21,iVar24 + uVar21);
                uVar11 = uVar21 + 1;
              } while ((uint)uVar3 != uVar21 + 1);
              *(uint *)(plVar4 + 7) = (int)plVar4[7] + uVar21 + 2;
              uVar11 = sqlite3VdbeAddOp4Int
                                 (plVar6,(*(char *)((long)plVar20 + 0x35) != '\x04') * '\x03' +
                                         '\x17',(int)plVar20[1],0,iVar24,(uint)uVar3);
              uVar26 = (ulong)uVar11;
              sqlite3VdbeAddOp3(plVar6,0xb,1,*(int *)((long)plVar20 + 0x3c),0);
            }
          }
        }
        iVar24 = (int)uVar26;
        lVar12 = plVar6[3];
        if (*(int *)(lVar12 + 0x44) + *(int *)(lVar12 + 0x48) < 0) {
          resizeResolveLabel(lVar12,plVar6);
        }
        else {
          *(int *)(*(long *)(lVar12 + 0x50) + (long)(int)~*(uint *)(plVar20 + 3) * 4) =
               (int)plVar6[0x13];
        }
        sqlite3VdbeAddOp3(plVar6,*(undefined1 *)((long)plVar20 + 0x35),(int)plVar20[7],
                          *(int *)((long)plVar20 + 0x3c),*(undefined1 *)((long)plVar20 + 0x36));
        iVar25 = (int)plVar6[0x13];
        if (0 < iVar25) {
          *(ushort *)(plVar6[0x12] + ((long)iVar25 * 3 + -3) * 8 + 2) =
               (ushort)*(byte *)((long)plVar20 + 0x37);
        }
        if (*(int *)((long)plVar20 + 0x24) != 0) {
          lVar12 = plVar6[3];
          if (*(int *)(lVar12 + 0x44) + *(int *)(lVar12 + 0x48) < 0) {
            resizeResolveLabel(lVar12,plVar6);
          }
          else {
            *(int *)(*(long *)(lVar12 + 0x50) + (long)(int)~*(uint *)(plVar20 + 5) * 4) = iVar25;
          }
          sqlite3VdbeAddOp3(plVar6,0x3c,*(int *)((long)plVar20 + 0x24),
                            *(int *)((long)plVar20 + 0x3c) + -1,0);
        }
        lVar12 = plVar6[3];
        if (iVar24 != 0) {
          if (iVar24 < 0) {
            iVar24 = (int)plVar6[0x13] + -1;
          }
          puVar15 = &dummy_68;
          if (*(char *)(*plVar6 + 99) == '\0') {
            puVar15 = (undefined1 *)(plVar6[0x12] + (long)iVar24 * 0x18);
          }
          *(int *)(puVar15 + 8) = (int)plVar6[0x13];
        }
      }
      if (((*(byte *)(lVar14 + 0x29) & 8) != 0) && (0 < (int)plVar20[8])) {
        if (*(int *)(lVar12 + 0x44) + *(int *)(lVar12 + 0x48) < 0) {
          resizeResolveLabel(lVar12,plVar6);
        }
        else {
          *(int *)(*(long *)(lVar12 + 0x50) + (long)(int)~*(uint *)(plVar20 + 2) * 4) =
               (int)plVar6[0x13];
        }
        uVar11 = *(uint *)(plVar20 + 8);
        if (0 < (int)uVar11) {
          puVar28 = (undefined4 *)(plVar20[9] + ((long)(int)uVar11 * 5 + -5) * 4);
          iVar24 = (int)plVar6[0x13];
          cVar22 = *(char *)(*plVar6 + 99);
          puVar2 = puVar28 + (ulong)uVar11 * -5;
          do {
            while( true ) {
              iVar18 = puVar28[1];
              iVar25 = iVar18 + 1;
              if (-1 < iVar25) break;
              if (cVar22 == '\0') {
                iVar25 = iVar24 + -1;
LAB_0042f723:
                lVar12 = plVar6[0x12];
                *(int *)(lVar12 + 8 + (long)iVar25 * 0x18) = iVar24;
                cVar10 = *(char *)(puVar28 + 4);
                if (cVar10 != -0x4d) goto LAB_0042f672;
                iVar25 = iVar18 + -1;
                if (iVar18 + -1 < 0) {
                  iVar25 = iVar24 + -1;
                }
              }
              else {
                cVar10 = *(char *)(puVar28 + 4);
                DAT_004db508 = iVar24;
                if (cVar10 == -0x4d) {
LAB_0042f703:
                  iVar25 = iVar24 + -1;
                }
                else {
LAB_0042f672:
                  iVar25 = puVar28[3];
                  if (iVar25 != 0) {
                    if ((*(uint *)(lVar14 + 0x28) & 0x40400) == 0x40000) {
                      if ((int)*plVar20 != 0) {
                        sqlite3VdbeAddOp3(plVar6,0x1b,*puVar28,iVar24 + 3,0);
                        iVar25 = puVar28[3];
                        iVar24 = (int)plVar6[0x13];
                      }
                      sqlite3VdbeAddOp4Int(plVar6,0x1c,(int)plVar20[1],iVar24 + 2,puVar28[2],iVar25)
                      ;
                      iVar18 = puVar28[1];
                      iVar24 = (int)plVar6[0x13];
                      iVar25 = iVar18 + 1;
                      if (iVar18 + 1 < 0) {
                        iVar25 = iVar24 + -1;
                      }
                      if (*(char *)(*plVar6 + 99) == '\0') {
                        *(int *)(plVar6[0x12] + (long)iVar25 * 0x18 + 8) = iVar24;
                        cVar10 = *(char *)(puVar28 + 4);
                      }
                      else {
                        cVar10 = *(char *)(puVar28 + 4);
                        DAT_004db508 = iVar24;
                      }
                    }
                    else if ((int)*plVar20 != 0) {
                      sqlite3VdbeAddOp3(plVar6,0x1b,*puVar28,iVar24 + 2,0);
                      iVar18 = puVar28[1];
                      cVar10 = *(char *)(puVar28 + 4);
                    }
                  }
                  sqlite3VdbeAddOp3(plVar6,cVar10,*puVar28,iVar18,0);
                  iVar24 = (int)plVar6[0x13];
                  cVar22 = *(char *)(*plVar6 + 99);
                  iVar25 = puVar28[1] + -1;
                  if (iVar25 < 0) goto LAB_0042f703;
                }
                if (cVar22 != '\0') goto LAB_0042f6ce;
                lVar12 = plVar6[0x12];
              }
              puVar28 = puVar28 + -5;
              cVar22 = '\0';
              *(int *)(lVar12 + (long)iVar25 * 0x18 + 8) = iVar24;
              if (puVar28 == puVar2) goto LAB_0042f76f;
            }
            if (cVar22 == '\0') goto LAB_0042f723;
            cVar10 = *(char *)(puVar28 + 4);
            DAT_004db508 = iVar24;
            if (cVar10 != -0x4d) goto LAB_0042f672;
LAB_0042f6ce:
            puVar28 = puVar28 + -5;
            DAT_004db508 = iVar24;
          } while (puVar28 != puVar2);
        }
LAB_0042f76f:
        lVar12 = plVar6[3];
      }
      if (*(int *)(lVar12 + 0x44) + *(int *)(lVar12 + 0x48) < 0) {
        resizeResolveLabel(lVar12,plVar6);
      }
      else {
        *(int *)(*(long *)(lVar12 + 0x50) + (long)(int)~*(uint *)((long)plVar20 + 0xc) * 4) =
             (int)plVar6[0x13];
      }
      iVar24 = *(int *)((long)plVar20 + 0x14);
      if (iVar24 != 0) {
        iVar25 = (int)plVar6[0x13];
        lVar12 = (long)iVar25;
        if (iVar25 < *(int *)((long)plVar6 + 0x9c)) {
          iVar25 = iVar25 + 1;
          lVar16 = plVar6[0x12];
          *(int *)(plVar6 + 0x13) = iVar25;
          *(int *)(lVar16 + 8 + lVar12 * 0x18) = iVar24;
          *(undefined4 *)(lVar16 + 0xc + lVar12 * 0x18) = 0;
          *(undefined8 *)(lVar16 + 0x10 + lVar12 * 0x18) = 0;
          *(undefined8 *)(lVar16 + lVar12 * 0x18) = 0xb;
        }
        else {
          growOp3(plVar6,0xb,0);
          iVar24 = *(int *)((long)plVar20 + 0x14);
          iVar25 = (int)plVar6[0x13];
        }
        if (iVar24 < 0) {
          if (*(char *)(*plVar6 + 99) != '\0') goto LAB_0042f438;
          puVar15 = (undefined1 *)(plVar6[0x12] + (long)(iVar25 + -1) * 0x18);
          *(int *)(puVar15 + 8) = iVar25;
        }
        else if (*(char *)(*plVar6 + 99) == '\0') {
          lVar12 = plVar6[0x12];
          *(int *)(lVar12 + 8 + (long)iVar24 * 0x18) = iVar25;
          if (iVar24 < 2) {
            puVar15 = (undefined1 *)(lVar12 + (long)(iVar25 + -1) * 0x18);
          }
          else {
            puVar15 = (undefined1 *)(lVar12 + -0x30 + (long)iVar24 * 0x18);
          }
        }
        else {
LAB_0042f438:
          puVar15 = &dummy_68;
          DAT_004db508 = iVar25;
        }
        *(int *)(puVar15 + 8) = iVar25;
      }
      if ((int)plVar20[6] == 0) {
        iVar24 = (int)*plVar20;
        if (iVar24 != 0) goto LAB_0042f040;
LAB_0042ef2a:
        uVar27 = uVar27 - 1;
        plVar20 = plVar20 + -0xc;
        if (uVar27 == 0xffffffff) break;
        goto LAB_0042ef3c;
      }
      sqlite3VdbeAddOp3(plVar6,0x3c,*(uint *)((long)plVar20 + 0x2c) >> 1,(int)plVar20[6],0);
      iVar24 = (int)*plVar20;
      if (iVar24 == 0) goto LAB_0042ef2a;
LAB_0042f040:
      uVar11 = *(uint *)(lVar14 + 0x28);
      iVar25 = (int)plVar6[0x13];
      if (iVar25 < *(int *)((long)plVar6 + 0x9c)) {
        *(int *)(plVar6 + 0x13) = iVar25 + 1;
        lVar12 = (long)iVar25;
        lVar14 = plVar6[0x12];
        *(int *)(lVar14 + 4 + lVar12 * 0x18) = iVar24;
        *(undefined8 *)(lVar14 + 8 + lVar12 * 0x18) = 0;
        *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
        *(undefined4 *)(lVar14 + lVar12 * 0x18) = 0x31;
      }
      else {
        iVar25 = growOp3(plVar6,0x31,iVar24,0);
      }
      if ((uVar11 & 0x40) == 0) {
        sqlite3VdbeAddOp3(plVar6,0x86,*(int *)((long)plVar20 + 4),0,0);
      }
      if ((uVar11 & 0x200) == 0) {
        if (((uVar11 & 0x2000) != 0) && (lVar14 = plVar20[8], lVar14 != 0)) {
LAB_0042f0b9:
          lVar12 = *(long *)(lVar14 + 0x30);
          if (lVar12 == 0) {
            iVar24 = -0x8000;
          }
          else if (*(long *)(*(long *)(lVar7 + 0x20) + 0x18) == lVar12) {
            iVar24 = 0;
          }
          else {
            iVar24 = 0;
            plVar13 = (long *)(*(long *)(lVar7 + 0x20) + 0x38);
            do {
              iVar24 = iVar24 + 1;
              lVar16 = *plVar13;
              plVar13 = plVar13 + 4;
            } while (lVar12 != lVar16);
          }
          sqlite3VdbeAddOp3(plVar6,99,(int)plVar20[1],*(undefined4 *)(lVar14 + 0x58),iVar24);
          sqlite3VdbeSetP4KeyInfo(plVar4,lVar14);
          goto LAB_0042f10f;
        }
      }
      else {
        if ((uVar11 & 0x2000) != 0) {
          lVar14 = plVar20[8];
          goto LAB_0042f0b9;
        }
LAB_0042f10f:
        sqlite3VdbeAddOp3(plVar6,0x86,(int)plVar20[1],0,0);
      }
      iVar24 = *(int *)((long)plVar20 + 0x1c);
      if (*(char *)((long)plVar20 + 0x35) == 'B') {
        sqlite3VdbeAddOp3(plVar6,0xc,(int)plVar20[7],iVar24,0);
        iVar18 = (int)plVar6[0x13];
      }
      else {
        iVar18 = (int)plVar6[0x13];
        lVar14 = (long)iVar18;
        if (iVar18 < *(int *)((long)plVar6 + 0x9c)) {
          iVar18 = iVar18 + 1;
          lVar12 = plVar6[0x12];
          *(int *)(plVar6 + 0x13) = iVar18;
          *(int *)(lVar12 + 8 + lVar14 * 0x18) = iVar24;
          *(undefined4 *)(lVar12 + 0xc + lVar14 * 0x18) = 0;
          *(undefined8 *)(lVar12 + 0x10 + lVar14 * 0x18) = 0;
          *(undefined8 *)(lVar12 + lVar14 * 0x18) = 0xb;
        }
        else {
          growOp3(plVar6,0xb,0);
          iVar18 = (int)plVar6[0x13];
        }
      }
      if (iVar25 < 0) {
        iVar25 = iVar18 + -1;
      }
      puVar15 = &dummy_68;
      if (*(char *)(*plVar6 + 99) == '\0') {
        puVar15 = (undefined1 *)(plVar6[0x12] + (long)iVar25 * 0x18);
      }
      uVar27 = uVar27 - 1;
      *(int *)(puVar15 + 8) = iVar18;
      plVar20 = plVar20 + -0xc;
    } while (uVar27 != 0xffffffff);
  }
  lVar14 = plVar6[3];
  if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
    resizeResolveLabel(lVar14,plVar6);
  }
  else {
    *(int *)(*(long *)(lVar14 + 0x50) + (long)(int)~*(uint *)((long)param_1 + 0x34) * 4) =
         (int)plVar6[0x13];
  }
  plVar20 = param_1 + 0x6b;
  iVar24 = 0;
  if ((char)param_1[8] != '\0') {
    do {
      lVar14 = (ulong)*(byte *)((long)plVar20 + 0x34) * 0x70 + lVar5;
      if ((*(byte *)(lVar14 + 0x45) & 0x10) == 0) {
        uVar27 = *(uint *)(plVar20[10] + 0x28);
        if ((uVar27 & 0x240) == 0) {
          if ((uVar27 & 0x2000) == 0) goto LAB_0042f238;
          lVar14 = plVar20[8];
        }
        else {
          lVar14 = *(long *)(plVar20[10] + 0x20);
        }
        if ((lVar14 != 0) && (*(char *)(lVar7 + 99) == '\0')) {
          lVar12 = *(long *)(lVar5 + 0x28 + (ulong)*(byte *)((long)plVar20 + 0x34) * 0x70);
          iVar25 = (int)lVar9;
          if ((*(char *)((long)param_1 + 0x42) != '\0') &&
             ((*(byte *)(*(long *)(lVar14 + 0x18) + 0x30) & 0x80) == 0)) {
            iVar25 = *(int *)((long)param_1 + 0x4c);
          }
          iVar23 = (int)plVar20[4] + 1;
          iVar18 = iVar23;
          if (iVar23 < 0) {
            iVar18 = (int)plVar6[0x13] + -1;
          }
          pcVar19 = &dummy_68;
          if (*(char *)(*plVar6 + 99) == '\0') {
            pcVar19 = (char *)(plVar6[0x12] + (long)iVar18 * 0x18);
          }
          iVar18 = *(int *)((long)plVar20 + 4);
          pcVar1 = pcVar19 + (long)(iVar25 - iVar23) * 0x18;
          do {
            if (*(int *)(pcVar19 + 4) == iVar18) {
              cVar22 = *pcVar19;
              if (cVar22 == '\\') {
                uVar27 = *(uint *)(pcVar19 + 8);
                if ((*(uint *)(lVar12 + 0x30) & 0x80) == 0) {
                  if (((*(uint *)(lVar12 + 0x30) & 0x20) != 0) && (-1 < (short)uVar27)) {
                    iVar25 = 0;
                    pbVar17 = (byte *)(*(long *)(lVar12 + 8) + 0xe);
                    do {
                      if ((*pbVar17 & 0x20) != 0) {
                        uVar27 = uVar27 + 1;
                      }
                      iVar25 = iVar25 + 1;
                      pbVar17 = pbVar17 + 0x10;
                    } while (iVar25 <= (short)uVar27);
                  }
                }
                else {
                  lVar16 = *(long *)(lVar12 + 0x10);
                  while( true ) {
                    if (lVar16 == 0) {
                    /* WARNING: Does not return */
                      pcVar8 = (code *)invalidInstructionException();
                      (*pcVar8)();
                    }
                    if ((*(byte *)(lVar16 + 99) & 3) == 2) break;
                    lVar16 = *(long *)(lVar16 + 0x28);
                  }
                  uVar27 = (uint)*(ushort *)(*(long *)(lVar16 + 8) + (long)(int)uVar27 * 2);
                }
                if (*(ushort *)(lVar14 + 0x60) != 0) {
                  lVar16 = 0;
                  do {
                    if (*(short *)(*(long *)(lVar14 + 8) + lVar16 * 2) == (short)uVar27) {
                      if (-1 < (short)lVar16) {
                        *(ulong *)(pcVar19 + 4) = CONCAT44((int)(short)lVar16,(int)plVar20[1]);
                      }
                      break;
                    }
                    lVar16 = lVar16 + 1;
                  } while ((int)lVar16 < (int)(uint)*(ushort *)(lVar14 + 0x60));
                }
              }
              else if (cVar22 == -0x7b) {
                lVar16 = plVar20[1];
                *pcVar19 = -0x74;
                *(int *)(pcVar19 + 4) = (int)lVar16;
              }
              else if (cVar22 == '\x16') {
                *(int *)(pcVar19 + 4) = (int)plVar20[1];
              }
            }
            pcVar19 = pcVar19 + 0x18;
          } while (pcVar19 < pcVar1);
        }
      }
      else {
        translateColumnToCopy_isra_0
                  (*plVar4,plVar4[2],(int)plVar20[4],*(undefined4 *)((long)plVar20 + 4),
                   *(undefined4 *)(lVar14 + 0x40),0);
      }
LAB_0042f238:
      iVar24 = iVar24 + 1;
      plVar20 = plVar20 + 0xc;
    } while (iVar24 < (int)(uint)*(byte *)(param_1 + 8));
  }
  if (param_1[0xb] != 0) {
    whereUndoExprMods(param_1);
  }
  *(int *)(plVar4 + 0x17) = (int)param_1[7];
  whereInfoFree(lVar7,param_1);
  return;
}

