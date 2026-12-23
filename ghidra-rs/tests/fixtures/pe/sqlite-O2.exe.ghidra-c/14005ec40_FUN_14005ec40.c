
void FUN_14005ec40(undefined **param_1,int *param_2,uint param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  longlong *plVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  bool bVar6;
  short sVar7;
  int iVar8;
  uint uVar9;
  longlong *plVar10;
  undefined **ppuVar11;
  code *pcVar12;
  char *pcVar13;
  char cVar14;
  longlong lVar15;
  longlong *plVar16;
  undefined *puVar17;
  longlong lVar18;
  undefined4 uVar19;
  ulonglong uVar20;
  byte *pbVar21;
  char *pcVar22;
  byte *pbVar23;
  undefined8 uVar24;
  char cVar25;
  uint uVar26;
  longlong lVar27;
  
  plVar3 = (longlong *)*param_1;
  if (*(char *)((longlong)plVar3 + 99) != '\0') goto LAB_14005ec61;
  if (*(char *)((longlong)plVar3 + 0xc5) == '\0') {
    uVar26 = *(uint *)((longlong)plVar3 + 0x2c);
    lVar18 = *(longlong *)(plVar3[4] + 0x18);
    *(undefined1 *)(plVar3 + 0xc) = *(undefined1 *)(lVar18 + 0x71);
    if (((*(byte *)(lVar18 + 0x72) & 1) == 0) &&
       (uVar9 = FUN_140043ae0(plVar3,0,(ulonglong *)(param_1 + 1),(longlong *)0x0), uVar9 != 0)) {
LAB_14005ed7c:
      *(uint *)(param_1 + 3) = uVar9;
      *(int *)(param_1 + 6) = *(int *)(param_1 + 6) + 1;
      goto LAB_14005ec61;
    }
    uVar20 = (ulonglong)(int)plVar3[5];
    if (1 < (longlong)uVar20) {
      lVar18 = uVar20 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(plVar3[4] + lVar18) + 0x72) & 1) == 0) &&
           (uVar9 = FUN_140043ae0(plVar3,(ulonglong)((int)uVar20 - 1),(ulonglong *)(param_1 + 1),
                                  (longlong *)0x0), uVar9 != 0)) goto LAB_14005ed7c;
        lVar18 = lVar18 + -0x20;
        bVar6 = 2 < uVar20;
        uVar20 = uVar20 - 1;
      } while (bVar6);
    }
    if ((uVar26 & 1) == 0) {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) & 0xfe;
    }
    if (*(char *)((longlong)plVar3 + 0x6b) != '\0') {
      *(byte *)((longlong)plVar3 + 0x2c) = *(byte *)((longlong)plVar3 + 0x2c) | 0x10;
    }
  }
  if (param_4 != 0) {
    *(char *)((longlong)plVar3 + 0x67) = *(char *)((longlong)plVar3 + 0x67) + '\x01';
  }
  if (*(longlong *)(param_2 + 2) == 0) {
    plVar10 = (longlong *)(param_2 + 4);
  }
  else {
    plVar10 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    lVar18 = -0x100000000;
    do {
      lVar18 = lVar18 + 0x100000000;
      lVar27 = *plVar10;
      plVar10 = plVar10 + 4;
    } while (lVar27 != *(longlong *)(param_2 + 2));
    plVar10 = (longlong *)(*(longlong *)(*param_1 + 0x20) + (lVar18 >> 0x1b));
  }
  plVar10 = (longlong *)FUN_140011020((longlong *)param_1,param_3,*(byte **)(param_2 + 6),*plVar10);
  if (param_4 == 0) {
    if (plVar10 == (longlong *)0x0) goto LAB_14005ec61;
  }
  else {
    *(char *)((longlong)plVar3 + 0x67) = *(char *)((longlong)plVar3 + 0x67) + -1;
    if (plVar10 == (longlong *)0x0) {
      puVar17 = *param_1;
      iVar8 = *(int *)(puVar17 + 0x28);
      if (0 < iVar8) {
        lVar18 = *(longlong *)(param_2 + 4);
        lVar27 = 0;
        do {
          if (*(longlong *)(*(longlong *)(puVar17 + 0x20) + 8 + lVar27 * 0x20) != 0) {
            if (lVar18 != 0) {
              lVar15 = 0;
              do {
                bVar1 = *(byte *)(lVar18 + lVar15);
                bVar2 = *(byte *)(*(longlong *)(*(longlong *)(puVar17 + 0x20) + lVar27 * 0x20) +
                                 lVar15);
                if (bVar1 == bVar2) {
                  if ((ulonglong)bVar1 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) goto LAB_14005ee04;
                lVar15 = lVar15 + 1;
              } while( true );
            }
            ppuVar11 = (undefined **)param_1[0x14];
            if ((undefined **)param_1[0x14] == (undefined **)0x0) {
              ppuVar11 = param_1;
            }
            if (((*(uint *)((longlong)ppuVar11 + 0x74) >> ((uint)lVar27 & 0x1f) & 1) == 0) &&
               (*(uint *)((longlong)ppuVar11 + 0x74) =
                     *(uint *)((longlong)ppuVar11 + 0x74) | 1 << ((byte)lVar27 & 0x1f), lVar27 == 1)
               ) {
              FUN_140020ab0((longlong *)ppuVar11);
              iVar8 = *(int *)(puVar17 + 0x28);
            }
          }
LAB_14005ee04:
          lVar27 = lVar27 + 1;
        } while (lVar27 < iVar8);
      }
      FUN_140080c30((longlong *)param_1);
      goto LAB_14005ec61;
    }
  }
  if (plVar10[0xc] == 0) {
    uVar26 = 0xffff8000;
    cVar14 = *(char *)((longlong)plVar10 + 0x3f);
  }
  else {
    plVar16 = (longlong *)(plVar3[4] + 0x18);
    uVar26 = 0xffffffff;
    do {
      uVar26 = uVar26 + 1;
      lVar18 = *plVar16;
      plVar16 = plVar16 + 4;
    } while (lVar18 != plVar10[0xc]);
    cVar14 = *(char *)((longlong)plVar10 + 0x3f);
  }
  if ((cVar14 == '\x01') && (iVar8 = FUN_140088650((ulonglong *)param_1,plVar10), iVar8 != 0))
  goto LAB_14005ec61;
  pcVar22 = "sqlite_master";
  if (uVar26 == 1) {
    pcVar22 = "sqlite_temp_master";
  }
  uVar4 = *(undefined8 *)(plVar3[4] + (longlong)(int)uVar26 * 0x20);
  puVar17 = *param_1;
  if (((*(code **)(puVar17 + 0x1f8) != (code *)0x0) && (puVar17[0xc5] == '\0')) &&
     (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
    uVar9 = (**(code **)(puVar17 + 0x1f8))
                      (*(undefined8 *)(puVar17 + 0x200),9,pcVar22,0,uVar4,param_1[0x2a]);
    if (uVar9 == 1) {
LAB_14005f1bc:
      uVar19 = 0x17;
    }
    else {
      if ((uVar9 & 0xfffffffd) == 0) {
        if (uVar9 != 0) goto LAB_14005ec61;
        goto LAB_14005ef61;
      }
LAB_14005f1ef:
      uVar19 = 1;
    }
    FUN_1400117e0((longlong *)param_1);
    *(undefined4 *)(param_1 + 3) = uVar19;
    goto LAB_14005ec61;
  }
LAB_14005ef61:
  if (param_3 == 0) {
    if (*(char *)((longlong)plVar10 + 0x3f) != '\x01') {
      cVar14 = (uVar26 == 1) * '\x02' + '\v';
      goto LAB_14005efbb;
    }
    plVar16 = plVar10 + 10;
    do {
      puVar5 = (undefined8 *)*plVar16;
      plVar16 = puVar5 + 5;
    } while ((longlong *)*puVar5 != plVar3);
    uVar24 = *(undefined8 *)(puVar5[1] + 8);
    cVar14 = '\x1e';
  }
  else {
    cVar14 = (uVar26 != 1) * '\x02' + '\x0f';
LAB_14005efbb:
    uVar24 = 0;
  }
  pbVar23 = (byte *)*plVar10;
  puVar17 = *param_1;
  pcVar12 = *(code **)(puVar17 + 0x1f8);
  if (pcVar12 != (code *)0x0) {
    if ((puVar17[0xc5] == '\0') && (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
      uVar9 = (*pcVar12)(*(undefined8 *)(puVar17 + 0x200),cVar14,pbVar23,uVar24,uVar4,param_1[0x2a])
      ;
      if (uVar9 == 1) goto LAB_14005f1bc;
      if ((uVar9 & 0xfffffffd) != 0) goto LAB_14005f1ef;
      if (uVar9 != 0) goto LAB_14005ec61;
      pbVar23 = (byte *)*plVar10;
      puVar17 = *param_1;
      pcVar12 = *(code **)(puVar17 + 0x1f8);
      if (pcVar12 == (code *)0x0) goto LAB_14005effc;
    }
    if ((puVar17[0xc5] == '\0') && (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
      uVar9 = (*pcVar12)(*(undefined8 *)(puVar17 + 0x200),9,pbVar23,0,uVar4,param_1[0x2a]);
      if (uVar9 == 1) goto LAB_14005f1bc;
      if ((uVar9 & 0xfffffffd) != 0) goto LAB_14005f1ef;
      if (uVar9 != 0) goto LAB_14005ec61;
      pbVar23 = (byte *)*plVar10;
    }
  }
LAB_14005effc:
  if (pbVar23 == (byte *)0x0) {
LAB_14005f32f:
    sVar7 = (short)*(uint *)(plVar10 + 6);
    if (((((*(uint *)(plVar10 + 6) & 0x1000) == 0) ||
         ((*(byte *)((longlong)plVar3 + 0x33) & 0x10) == 0)) || (plVar3[0x47] != 0)) ||
       (*(int *)((longlong)plVar3 + 0xe4) != 0)) {
      if (-1 < sVar7) goto LAB_14005f603;
    }
    else if (((0 < *(int *)((longlong)plVar3 + 0x21c)) && (-1 < sVar7)) && (plVar3[0x48] == 0))
    goto LAB_14005f603;
  }
  else {
    bVar1 = *pbVar23;
    cVar14 = '\0';
    if ((ulonglong)bVar1 == 0) {
      pcVar22 = "sqlite_";
LAB_14005f276:
      if (cVar14 != (&DAT_1400fd2b0)[(byte)*pcVar22]) goto LAB_14005f32f;
    }
    else {
      if ((bVar1 & 0xdf) != 0x53) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "sqlite_";
LAB_14005f273:
        cVar14 = *pcVar13;
        goto LAB_14005f276;
      }
      bVar1 = pbVar23[1];
      if ((ulonglong)bVar1 == 0) {
        pcVar22 = "qlite_";
        goto LAB_14005f276;
      }
      if ((bVar1 & 0xdf) != 0x51) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "qlite_";
        goto LAB_14005f273;
      }
      bVar1 = pbVar23[2];
      if ((ulonglong)bVar1 == 0) {
        pcVar22 = "lite_";
        goto LAB_14005f276;
      }
      if ((bVar1 & 0xdf) != 0x4c) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "lite_";
        goto LAB_14005f273;
      }
      bVar1 = pbVar23[3];
      if ((ulonglong)bVar1 == 0) {
        pcVar22 = "ite_";
        goto LAB_14005f276;
      }
      if ((bVar1 & 0xdf) != 0x49) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "ite_";
        goto LAB_14005f273;
      }
      bVar1 = pbVar23[4];
      if ((ulonglong)bVar1 == 0) {
        pcVar22 = "te_";
        goto LAB_14005f276;
      }
      if ((bVar1 & 0xdf) != 0x54) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "te_";
        goto LAB_14005f273;
      }
      bVar1 = pbVar23[5];
      if ((ulonglong)bVar1 == 0) {
        pcVar22 = "e_";
        goto LAB_14005f276;
      }
      if ((bVar1 & 0xdf) != 0x45) {
        pcVar13 = &DAT_1400fd2b0 + bVar1;
        pcVar22 = "e_";
        goto LAB_14005f273;
      }
      uVar20 = (ulonglong)pbVar23[6];
      if (uVar20 == 0) {
        pcVar22 = "_";
        goto LAB_14005f276;
      }
      if (uVar20 != 0x5f) {
        pcVar13 = &DAT_1400fd2b0 + uVar20;
        pcVar22 = "_";
        goto LAB_14005f273;
      }
    }
    bVar1 = pbVar23[7];
    cVar14 = '\0';
    if ((ulonglong)bVar1 == 0) {
      pcVar22 = "parameters";
      goto LAB_14005f5f0;
    }
    pcVar13 = &DAT_1400fd2b0 + bVar1;
    if ((bVar1 & 0xdf) == 0x53) {
      bVar2 = pbVar23[8];
      cVar25 = '\0';
      if ((ulonglong)bVar2 != 0) {
        if ((bVar2 & 0xdf) == 0x54) {
          bVar2 = pbVar23[9];
          if ((ulonglong)bVar2 == 0) {
            pbVar21 = &DAT_1401057b1;
            goto LAB_14005f3d1;
          }
          if ((bVar2 & 0xdf) == 0x41) {
            bVar2 = pbVar23[10];
            if ((ulonglong)bVar2 == 0) {
              pbVar21 = &DAT_1401057b2;
              goto LAB_14005f3d1;
            }
            if ((bVar2 & 0xdf) == 0x54) goto LAB_14005f603;
            pbVar21 = &DAT_1401057b2;
            pcVar22 = &DAT_1400fd2b0 + bVar2;
          }
          else {
            pbVar21 = &DAT_1401057b1;
            pcVar22 = &DAT_1400fd2b0 + bVar2;
          }
        }
        else {
          pbVar21 = &DAT_1401057b0;
          pcVar22 = &DAT_1400fd2b0 + bVar2;
        }
        goto LAB_14005f3cd;
      }
      pbVar21 = &DAT_1401057b0;
    }
    else {
      pbVar21 = &DAT_1401057af;
      pcVar22 = pcVar13;
LAB_14005f3cd:
      cVar25 = *pcVar22;
    }
LAB_14005f3d1:
    if (cVar25 != (&DAT_1400fd2b0)[*pbVar21]) {
      if ((bVar1 & 0xdf) == 0x50) {
        bVar1 = pbVar23[8];
        if ((ulonglong)bVar1 != 0) {
          if ((bVar1 & 0xdf) == 0x41) {
            bVar1 = pbVar23[9];
            if ((ulonglong)bVar1 == 0) {
              pcVar22 = "rameters";
              goto LAB_14005f5f0;
            }
            if ((bVar1 & 0xdf) == 0x52) {
              bVar1 = pbVar23[10];
              if ((ulonglong)bVar1 == 0) {
                pcVar22 = "ameters";
                goto LAB_14005f5f0;
              }
              if ((bVar1 & 0xdf) == 0x41) {
                bVar1 = pbVar23[0xb];
                if ((ulonglong)bVar1 == 0) {
                  pcVar22 = "meters";
                  goto LAB_14005f5f0;
                }
                if ((bVar1 & 0xdf) == 0x4d) {
                  bVar1 = pbVar23[0xc];
                  if ((ulonglong)bVar1 == 0) {
                    pcVar22 = "eters";
                    goto LAB_14005f5f0;
                  }
                  if ((bVar1 & 0xdf) == 0x45) {
                    bVar1 = pbVar23[0xd];
                    if ((ulonglong)bVar1 == 0) {
                      pcVar22 = "ters";
                      goto LAB_14005f5f0;
                    }
                    if ((bVar1 & 0xdf) == 0x54) {
                      bVar1 = pbVar23[0xe];
                      if ((ulonglong)bVar1 == 0) {
                        pcVar22 = "ers";
                        goto LAB_14005f5f0;
                      }
                      if ((bVar1 & 0xdf) == 0x45) {
                        bVar1 = pbVar23[0xf];
                        if ((ulonglong)bVar1 == 0) {
                          pcVar22 = "rs";
                          goto LAB_14005f5f0;
                        }
                        if ((bVar1 & 0xdf) == 0x52) {
                          bVar1 = pbVar23[0x10];
                          if ((ulonglong)bVar1 == 0) {
                            pcVar22 = "s";
                            goto LAB_14005f5f0;
                          }
                          if ((bVar1 & 0xdf) == 0x53) goto LAB_14005f603;
                          pcVar13 = &DAT_1400fd2b0 + bVar1;
                          pcVar22 = "s";
                        }
                        else {
                          pcVar13 = &DAT_1400fd2b0 + bVar1;
                          pcVar22 = "rs";
                        }
                      }
                      else {
                        pcVar13 = &DAT_1400fd2b0 + bVar1;
                        pcVar22 = "ers";
                      }
                    }
                    else {
                      pcVar13 = &DAT_1400fd2b0 + bVar1;
                      pcVar22 = "ters";
                    }
                  }
                  else {
                    pcVar13 = &DAT_1400fd2b0 + bVar1;
                    pcVar22 = "eters";
                  }
                }
                else {
                  pcVar13 = &DAT_1400fd2b0 + bVar1;
                  pcVar22 = "meters";
                }
              }
              else {
                pcVar13 = &DAT_1400fd2b0 + bVar1;
                pcVar22 = "ameters";
              }
            }
            else {
              pcVar13 = &DAT_1400fd2b0 + bVar1;
              pcVar22 = "rameters";
            }
          }
          else {
            pcVar13 = &DAT_1400fd2b0 + bVar1;
            pcVar22 = "arameters";
          }
          goto LAB_14005f5ed;
        }
        pcVar22 = "arameters";
      }
      else {
        pcVar22 = "parameters";
LAB_14005f5ed:
        cVar14 = *pcVar13;
      }
LAB_14005f5f0:
      if (cVar14 != (&DAT_1400fd2b0)[(byte)*pcVar22]) goto LAB_14005f624;
    }
LAB_14005f603:
    if (param_3 == 0) {
      if (*(char *)((longlong)plVar10 + 0x3f) != '\x02') goto LAB_14005f63e;
    }
    else if (*(char *)((longlong)plVar10 + 0x3f) == '\x02') {
LAB_14005f63e:
      lVar18 = FUN_140073ba0((longlong *)param_1);
      if (lVar18 != 0) {
        FUN_140080d00((longlong *)param_1,1,uVar26);
        if (param_3 == 0) {
          FUN_14008be50((longlong *)param_1,uVar26);
          FUN_14008bfd0(param_1,param_2,plVar10);
        }
        FUN_14008c350((longlong *)param_1,plVar10,uVar26,param_3);
      }
      goto LAB_14005ec61;
    }
  }
LAB_14005f624:
  FUN_1400117e0((longlong *)param_1);
LAB_14005ec61:
  FUN_1400504b0((longlong)plVar3,param_2);
  return;
}

