
void sqlite3DropTable(long *param_1,long param_2,int param_3,int param_4)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  undefined4 uVar9;
  long *plVar10;
  code *pcVar11;
  char *pcVar12;
  char cVar13;
  undefined4 uVar14;
  byte *pbVar15;
  long *plVar16;
  char *pcVar17;
  long lVar18;
  byte *pbVar19;
  long lVar20;
  long lVar21;
  byte *pbVar22;
  ulong uVar23;
  undefined8 uVar24;
  
  lVar21 = *param_1;
  if (*(char *)(lVar21 + 99) != '\0') goto LAB_0108c05c;
  if (*(char *)(lVar21 + 0xc5) == '\0') {
    uVar6 = *(uint *)(lVar21 + 0x2c);
    lVar18 = *(long *)(*(long *)(lVar21 + 0x20) + 0x18);
    *(undefined1 *)(lVar21 + 0x60) = *(undefined1 *)(lVar18 + 0x71);
    if (((*(byte *)(lVar18 + 0x72) & 1) == 0) &&
       (iVar5 = sqlite3InitOne(lVar21,0,param_1 + 1,0), iVar5 != 0)) {
LAB_0108c15c:
      *(int *)(param_1 + 3) = iVar5;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      goto LAB_0108c05c;
    }
    uVar1 = *(uint *)(lVar21 + 0x28);
    if (1 < (int)uVar1) {
      lVar18 = (ulong)uVar1 * 0x20 + -8;
      uVar23 = (ulong)uVar1;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar21 + 0x20) + lVar18) + 0x72) & 1) == 0) &&
           (iVar5 = sqlite3InitOne(lVar21,(int)uVar23 + -1,param_1 + 1,0), iVar5 != 0))
        goto LAB_0108c15c;
        lVar18 = lVar18 + -0x20;
        bVar4 = 2 < uVar23;
        uVar23 = uVar23 - 1;
      } while (bVar4);
    }
    if ((uVar6 & 1) == 0) {
      *(uint *)(lVar21 + 0x2c) = *(uint *)(lVar21 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar21 + 0x6b) != '\0') {
      *(uint *)(lVar21 + 0x2c) = *(uint *)(lVar21 + 0x2c) | 0x10;
    }
  }
  if (param_4 != 0) {
    *(char *)(lVar21 + 0x67) = *(char *)(lVar21 + 0x67) + '\x01';
  }
  if (*(long *)(param_2 + 8) == 0) {
    puVar7 = (undefined8 *)(param_2 + 0x10);
  }
  else {
    lVar18 = -0x100000000;
    plVar10 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar20 = *plVar10;
      lVar18 = lVar18 + 0x100000000;
      plVar10 = plVar10 + 4;
    } while (lVar20 != *(long *)(param_2 + 8));
    puVar7 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (lVar18 >> 0x1b));
  }
  puVar7 = (undefined8 *)sqlite3LocateTable(param_1,param_3,*(undefined8 *)(param_2 + 0x18),*puVar7)
  ;
  if (param_4 == 0) {
    if (puVar7 == (undefined8 *)0x0) goto LAB_0108c05c;
  }
  else {
    *(char *)(lVar21 + 0x67) = *(char *)(lVar21 + 0x67) + -1;
    if (puVar7 == (undefined8 *)0x0) {
      lVar18 = *param_1;
      iVar5 = *(int *)(lVar18 + 0x28);
      if (0 < iVar5) {
        pbVar22 = *(byte **)(param_2 + 0x10);
        lVar20 = 0;
        do {
          puVar7 = (undefined8 *)(*(long *)(lVar18 + 0x20) + lVar20 * 0x20);
          if (puVar7[1] != 0) {
            if (pbVar22 != (byte *)0x0) {
              pbVar15 = (byte *)*puVar7;
              pbVar19 = pbVar22;
              do {
                bVar2 = *pbVar19;
                if (bVar2 == *pbVar15) {
                  if (bVar2 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar15])
                goto LAB_0108c1e4;
                pbVar19 = pbVar19 + 1;
                pbVar15 = pbVar15 + 1;
              } while( true );
            }
            uVar6 = 1 << (ulong)((uint)lVar20 & 0x1f);
            plVar10 = param_1;
            if ((long *)param_1[0x14] != (long *)0x0) {
              plVar10 = (long *)param_1[0x14];
            }
            if (((*(uint *)((long)plVar10 + 0x74) & uVar6) == 0) &&
               (*(uint *)((long)plVar10 + 0x74) = *(uint *)((long)plVar10 + 0x74) | uVar6,
               lVar20 == 1)) {
              sqlite3OpenTempDatabase();
              iVar5 = *(int *)(lVar18 + 0x28);
            }
          }
LAB_0108c1e4:
          lVar20 = lVar20 + 1;
        } while (lVar20 < iVar5);
      }
      sqlite3ForceNotReadOnly(param_1);
      goto LAB_0108c05c;
    }
  }
  if (puVar7[0xc] == 0) {
    uVar23 = 0xffff8000;
  }
  else {
    uVar23 = 0xffffffff;
    plVar10 = (long *)(*(long *)(lVar21 + 0x20) + 0x18);
    do {
      lVar18 = *plVar10;
      uVar23 = (ulong)((int)uVar23 + 1);
      plVar10 = plVar10 + 4;
    } while (lVar18 != puVar7[0xc]);
  }
  if ((*(char *)((long)puVar7 + 0x3f) == '\x01') &&
     (iVar5 = sqlite3ViewGetColumnNames(param_1,puVar7), iVar5 != 0)) goto LAB_0108c05c;
  lVar18 = *param_1;
  uVar24 = *(undefined8 *)
            (*(long *)(lVar21 + 0x20) + (-(uVar23 >> 0x1f) & 0xffffffe000000000 | uVar23 << 5));
  pcVar12 = "sqlite_temp_master";
  if ((int)uVar23 != 1) {
    pcVar12 = "sqlite_master";
  }
  if (((*(code **)(lVar18 + 0x1f0) != (code *)0x0) && (*(char *)(lVar18 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar6 = (**(code **)(lVar18 + 0x1f0))
                      (*(undefined8 *)(lVar18 + 0x1f8),9,pcVar12,0,uVar24,param_1[0x2a]);
    if (uVar6 == 1) {
LAB_0108c4f4:
      uVar14 = 0x17;
      pcVar12 = "not authorized";
    }
    else {
      if ((uVar6 & 0xfffffffd) == 0) {
        if (uVar6 != 0) goto LAB_0108c05c;
        goto LAB_0108c31c;
      }
LAB_0108c528:
      uVar14 = 1;
      pcVar12 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar12);
    *(undefined4 *)(param_1 + 3) = uVar14;
    goto LAB_0108c05c;
  }
LAB_0108c31c:
  if (param_3 == 0) {
    if (*(char *)((long)puVar7 + 0x3f) != '\x01') {
      uVar9 = 0xb;
      uVar14 = 0xd;
      goto LAB_0108c378;
    }
    plVar10 = puVar7 + 10;
    do {
      plVar16 = (long *)*plVar10;
      plVar10 = plVar16 + 5;
    } while (*plVar16 != lVar21);
    uVar14 = 0x1e;
    uVar8 = *(undefined8 *)(plVar16[1] + 8);
  }
  else {
    uVar9 = 0x11;
    uVar14 = 0xf;
LAB_0108c378:
    uVar8 = 0;
    if ((int)uVar23 != 1) {
      uVar14 = uVar9;
    }
  }
  lVar18 = *param_1;
  pbVar22 = (byte *)*puVar7;
  pcVar11 = *(code **)(lVar18 + 0x1f0);
  if (pcVar11 != (code *)0x0) {
    if ((*(char *)(lVar18 + 0xc5) == '\0') && (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar6 = (*pcVar11)(*(undefined8 *)(lVar18 + 0x1f8),uVar14,pbVar22,uVar8,uVar24,param_1[0x2a]);
      if (uVar6 == 1) goto LAB_0108c4f4;
      if ((uVar6 & 0xfffffffd) != 0) goto LAB_0108c528;
      if (uVar6 != 0) goto LAB_0108c05c;
      lVar18 = *param_1;
      pbVar22 = (byte *)*puVar7;
      pcVar11 = *(code **)(lVar18 + 0x1f0);
      if (pcVar11 == (code *)0x0) goto LAB_0108c3ac;
    }
    if ((*(char *)(lVar18 + 0xc5) == '\0') && (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar6 = (*pcVar11)(*(undefined8 *)(lVar18 + 0x1f8),9,pbVar22,0,uVar24,param_1[0x2a]);
      if (uVar6 == 1) goto LAB_0108c4f4;
      if ((uVar6 & 0xfffffffd) != 0) goto LAB_0108c528;
      if (uVar6 != 0) goto LAB_0108c05c;
      pbVar22 = (byte *)*puVar7;
    }
  }
LAB_0108c3ac:
  if (pbVar22 == (byte *)0x0) {
LAB_0108c644:
    uVar6 = *(uint *)(puVar7 + 6);
    if (((((uVar6 >> 0xc & 1) == 0) || ((*(byte *)(lVar21 + 0x33) >> 4 & 1) == 0)) ||
        (*(long *)(lVar21 + 0x230) != 0)) || (*(int *)(lVar21 + 0xdc) != 0)) {
      if ((uVar6 >> 0xf & 1) == 0) goto LAB_0108c8e0;
    }
    else if (((0 < *(int *)(lVar21 + 0x214)) && ((uVar6 >> 0xf & 1) == 0)) &&
            (*(long *)(lVar21 + 0x238) == 0)) goto LAB_0108c8e0;
LAB_0108c8fc:
    pcVar12 = "table %s may not be dropped";
  }
  else {
    bVar2 = *pbVar22;
    if (bVar2 == 0) {
      pcVar12 = "sqlite_";
      cVar13 = '\0';
LAB_0108c5c0:
      if (cVar13 != sqlite3UpperToLower[(byte)*pcVar12]) goto LAB_0108c644;
    }
    else {
      if ((bVar2 & 0xdf) != 0x53) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "sqlite_";
LAB_0108c5bc:
        cVar13 = *pcVar17;
        goto LAB_0108c5c0;
      }
      bVar2 = pbVar22[1];
      if (bVar2 == 0) {
        pcVar12 = "qlite_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if ((bVar2 & 0xdf) != 0x51) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "qlite_";
        goto LAB_0108c5bc;
      }
      bVar2 = pbVar22[2];
      if (bVar2 == 0) {
        pcVar12 = "lite_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if ((bVar2 & 0xdf) != 0x4c) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "lite_";
        goto LAB_0108c5bc;
      }
      bVar2 = pbVar22[3];
      if (bVar2 == 0) {
        pcVar12 = "ite_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if ((bVar2 & 0xdf) != 0x49) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "ite_";
        goto LAB_0108c5bc;
      }
      bVar2 = pbVar22[4];
      if (bVar2 == 0) {
        pcVar12 = "te_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if ((bVar2 & 0xdf) != 0x54) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "te_";
        goto LAB_0108c5bc;
      }
      bVar2 = pbVar22[5];
      if (bVar2 == 0) {
        pcVar12 = "e_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if ((bVar2 & 0xdf) != 0x45) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "e_";
        goto LAB_0108c5bc;
      }
      bVar2 = pbVar22[6];
      if (bVar2 == 0) {
        pcVar12 = "_";
        cVar13 = '\0';
        goto LAB_0108c5c0;
      }
      if (bVar2 != 0x5f) {
        pcVar17 = sqlite3UpperToLower + bVar2;
        pcVar12 = "_";
        goto LAB_0108c5bc;
      }
    }
    bVar2 = pbVar22[7];
    if (bVar2 == 0) {
      pcVar12 = "parameters";
      cVar13 = '\0';
      goto LAB_0108c8c8;
    }
    pcVar17 = sqlite3UpperToLower + bVar2;
    if ((bVar2 & 0xdf) == 0x53) {
      bVar3 = pbVar22[8];
      if (bVar3 != 0) {
        if ((bVar3 & 0xdf) == 0x54) {
          bVar3 = pbVar22[9];
          if (bVar3 == 0) {
            cVar13 = '\0';
            pbVar19 = &DAT_0100160f;
            goto LAB_0108c6e4;
          }
          if ((bVar3 & 0xdf) == 0x41) {
            bVar3 = pbVar22[10];
            if (bVar3 == 0) {
              cVar13 = '\0';
              pbVar19 = &DAT_01001610;
              goto LAB_0108c6e4;
            }
            if ((bVar3 & 0xdf) == 0x54) goto LAB_0108c8e0;
            pbVar19 = &DAT_01001610;
            pcVar12 = sqlite3UpperToLower + bVar3;
          }
          else {
            pbVar19 = &DAT_0100160f;
            pcVar12 = sqlite3UpperToLower + bVar3;
          }
        }
        else {
          pbVar19 = &DAT_0100160e;
          pcVar12 = sqlite3UpperToLower + bVar3;
        }
        goto LAB_0108c6e0;
      }
      cVar13 = '\0';
      pbVar19 = &DAT_0100160e;
    }
    else {
      pbVar19 = &DAT_0100160d;
      pcVar12 = pcVar17;
LAB_0108c6e0:
      cVar13 = *pcVar12;
    }
LAB_0108c6e4:
    if (cVar13 != sqlite3UpperToLower[*pbVar19]) {
      if ((bVar2 & 0xdf) == 0x50) {
        bVar2 = pbVar22[8];
        if (bVar2 != 0) {
          if ((bVar2 & 0xdf) == 0x41) {
            bVar2 = pbVar22[9];
            if (bVar2 == 0) {
              pcVar12 = "rameters";
              cVar13 = '\0';
              goto LAB_0108c8c8;
            }
            if ((bVar2 & 0xdf) == 0x52) {
              bVar2 = pbVar22[10];
              if (bVar2 == 0) {
                pcVar12 = "ameters";
                cVar13 = '\0';
                goto LAB_0108c8c8;
              }
              if ((bVar2 & 0xdf) == 0x41) {
                bVar2 = pbVar22[0xb];
                if (bVar2 == 0) {
                  pcVar12 = "meters";
                  cVar13 = '\0';
                  goto LAB_0108c8c8;
                }
                if ((bVar2 & 0xdf) == 0x4d) {
                  bVar2 = pbVar22[0xc];
                  if (bVar2 == 0) {
                    pcVar12 = "eters";
                    cVar13 = '\0';
                    goto LAB_0108c8c8;
                  }
                  if ((bVar2 & 0xdf) == 0x45) {
                    bVar2 = pbVar22[0xd];
                    if (bVar2 == 0) {
                      pcVar12 = "ters";
                      cVar13 = '\0';
                      goto LAB_0108c8c8;
                    }
                    if ((bVar2 & 0xdf) == 0x54) {
                      bVar2 = pbVar22[0xe];
                      if (bVar2 == 0) {
                        pcVar12 = "ers";
                        cVar13 = '\0';
                        goto LAB_0108c8c8;
                      }
                      if ((bVar2 & 0xdf) == 0x45) {
                        bVar2 = pbVar22[0xf];
                        if (bVar2 == 0) {
                          pcVar12 = "rs";
                          cVar13 = '\0';
                          goto LAB_0108c8c8;
                        }
                        if ((bVar2 & 0xdf) == 0x52) {
                          bVar2 = pbVar22[0x10];
                          if (bVar2 == 0) {
                            pcVar12 = "s";
                            cVar13 = '\0';
                            goto LAB_0108c8c8;
                          }
                          if ((bVar2 & 0xdf) == 0x53) goto LAB_0108c8e0;
                          pcVar17 = sqlite3UpperToLower + bVar2;
                          pcVar12 = "s";
                        }
                        else {
                          pcVar17 = sqlite3UpperToLower + bVar2;
                          pcVar12 = "rs";
                        }
                      }
                      else {
                        pcVar17 = sqlite3UpperToLower + bVar2;
                        pcVar12 = "ers";
                      }
                    }
                    else {
                      pcVar17 = sqlite3UpperToLower + bVar2;
                      pcVar12 = "ters";
                    }
                  }
                  else {
                    pcVar17 = sqlite3UpperToLower + bVar2;
                    pcVar12 = "eters";
                  }
                }
                else {
                  pcVar17 = sqlite3UpperToLower + bVar2;
                  pcVar12 = "meters";
                }
              }
              else {
                pcVar17 = sqlite3UpperToLower + bVar2;
                pcVar12 = "ameters";
              }
            }
            else {
              pcVar17 = sqlite3UpperToLower + bVar2;
              pcVar12 = "rameters";
            }
          }
          else {
            pcVar17 = sqlite3UpperToLower + bVar2;
            pcVar12 = "arameters";
          }
          goto LAB_0108c8c4;
        }
        pcVar12 = "arameters";
        cVar13 = '\0';
      }
      else {
        pcVar12 = "parameters";
LAB_0108c8c4:
        cVar13 = *pcVar17;
      }
LAB_0108c8c8:
      if (cVar13 != sqlite3UpperToLower[(byte)*pcVar12]) goto LAB_0108c8fc;
    }
LAB_0108c8e0:
    bVar4 = *(char *)((long)puVar7 + 0x3f) == '\x02';
    if (param_3 == 0) {
      if (!bVar4) goto LAB_0108c920;
      pcVar12 = "use DROP VIEW to delete view %s";
    }
    else {
      if (bVar4) {
LAB_0108c920:
        lVar18 = sqlite3GetVdbe(param_1);
        if (lVar18 != 0) {
          sqlite3BeginWriteOperation(param_1,1,uVar23);
          if (param_3 == 0) {
            sqlite3ClearStatTables(param_1,uVar23,&DAT_01003012,*puVar7);
            sqlite3FkDropTable(param_1,param_2,puVar7);
          }
          sqlite3CodeDropTable(param_1,puVar7,uVar23,param_3);
        }
        goto LAB_0108c05c;
      }
      pcVar12 = "use DROP TABLE to delete table %s";
    }
  }
  sqlite3ErrorMsg(param_1,pcVar12);
LAB_0108c05c:
  sqlite3SrcListDelete(lVar21,param_2);
  return;
}

