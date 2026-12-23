
/* WARNING: Type propagation algorithm not settling */

undefined8 FUN_140087090(longlong *param_1,longlong param_2)

{
  char cVar1;
  undefined2 uVar2;
  short sVar3;
  int iVar4;
  ulonglong *puVar5;
  ulonglong uVar6;
  int *piVar7;
  int *piVar8;
  uint *puVar9;
  undefined8 *puVar10;
  undefined8 *puVar11;
  bool bVar12;
  undefined1 uVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  undefined8 *puVar18;
  int *piVar19;
  longlong *plVar20;
  undefined7 extraout_var;
  int *piVar21;
  longlong lVar22;
  undefined8 uVar23;
  char *pcVar24;
  char *pcVar25;
  longlong lVar26;
  byte *pbVar27;
  undefined8 *puVar28;
  char *pcVar29;
  longlong lVar30;
  char cVar31;
  uint *puVar32;
  longlong *plVar33;
  byte *pbVar34;
  byte bVar35;
  longlong lVar36;
  uint uVar37;
  uint uVar38;
  ulonglong uVar39;
  longlong lVar40;
  longlong *plVar41;
  longlong lVar42;
  undefined8 *local_b0;
  longlong local_90;
  int *local_70;
  
  puVar5 = (ulonglong *)*param_1;
  uVar6 = *puVar5;
  uVar16 = *(uint *)(param_2 + 4);
  *(uint *)(param_2 + 4) = uVar16 | 0x40;
  if (*(char *)(uVar6 + 99) != '\0') {
    return 2;
  }
  if ((uVar16 & 0x40) != 0) {
    return 1;
  }
  if (*(short *)((longlong)param_1 + 0x24) != 0) {
    iVar14 = *(int *)((longlong)puVar5 + 0x84) + 1;
    *(int *)((longlong)puVar5 + 0x84) = iVar14;
    *(int *)(param_2 + 0x10) = iVar14;
  }
  piVar7 = *(int **)(param_2 + 0x20);
  piVar8 = *(int **)(param_2 + 0x28);
  puVar18 = *(undefined8 **)(param_2 + 0x68);
  if ((puVar5[0x2f] == 0) || ((uVar16 & 0x200000) == 0)) {
    if (puVar18 != (undefined8 *)0x0) goto LAB_14008717f;
  }
  else {
    if (puVar18 == (undefined8 *)0x0) {
      puVar18 = FUN_14001cfd0(uVar6,0x40);
      if (puVar18 == (undefined8 *)0x0) {
        *(undefined8 *)(param_2 + 0x68) = 0;
        return 2;
      }
      puVar18[6] = 0;
      puVar18[7] = 0;
      puVar18[4] = 0;
      puVar18[5] = 0;
      puVar18[2] = 0;
      puVar18[3] = 0;
      *puVar18 = 0;
      puVar18[1] = 0;
      *(undefined8 **)(param_2 + 0x68) = puVar18;
    }
    *(undefined4 *)((longlong)puVar18 + 4) = 1;
LAB_14008717f:
    if ((int)puVar5[6] == 0) {
      puVar18[1] = puVar5[0x2f];
      puVar5[0x2f] = (ulonglong)puVar18;
    }
  }
  FUN_140088430((longlong)puVar5,piVar8);
  if (0 < *piVar8) {
    iVar14 = 0;
    plVar33 = (longlong *)(piVar8 + 2);
LAB_1400871f5:
    if (plVar33[4] == 0) {
      pbVar34 = (byte *)plVar33[2];
      if (pbVar34 == (byte *)0x0) {
        uVar16 = FUN_14007c190(param_1,plVar33[5]);
        if (uVar16 != 0) {
          return 2;
        }
        uVar13 = FUN_1400884b0((longlong *)puVar5,(longlong)plVar33);
        if ((int)CONCAT71(extraout_var,uVar13) != 0) {
          return 2;
        }
      }
      else {
        piVar19 = (int *)puVar5[0x2f];
        if ((((piVar19 != (int *)0x0) && ((int)puVar5[6] == 0)) && (plVar33[1] == 0)) &&
           ((*(uint *)(plVar33 + 8) & 0x100) == 0)) {
          do {
            if (0 < (longlong)*piVar19) {
              lVar22 = 0;
LAB_140087252:
              plVar20 = (longlong *)(piVar19 + lVar22 * 0xc + 4);
              lVar26 = 0;
              do {
                bVar35 = pbVar34[lVar26];
                if (bVar35 == *(byte *)(*(longlong *)(piVar19 + lVar22 * 0xc + 4) + lVar26)) {
                  if ((ulonglong)bVar35 == 0) {
                    if ((plVar20[3] != 0) || ((*(uint *)(plVar33 + 8) & 4) != 0))
                    goto LAB_140088365;
                    uVar39 = *puVar5;
                    puVar18 = (undefined8 *)FUN_14000e500(uVar39,0x68);
                    if (puVar18 == (undefined8 *)0x0) {
                      return 2;
                    }
                    piVar21 = (int *)plVar20[4];
                    if (piVar21 == (int *)0x0) {
                      piVar21 = (int *)FUN_14000e500(uVar39,0x14);
                      plVar20[4] = (longlong)piVar21;
                      if ((piVar21 == (int *)0x0) ||
                         (lVar22 = FUN_1400896f0((longlong *)puVar5,FUN_140001fc0,(longlong)piVar21)
                         , lVar22 == 0)) {
                        FUN_140001fc0(uVar39,puVar18);
                        return 2;
                      }
                      *(char *)((longlong)piVar21 + 0x12) = (char)plVar20[5];
                    }
                    plVar33[4] = (longlong)puVar18;
                    *(undefined4 *)((longlong)puVar18 + 0x2c) = 1;
                    uVar23 = FUN_14000e260(uVar39,(undefined8 *)*plVar20);
                    *puVar18 = uVar23;
                    *(undefined2 *)((longlong)puVar18 + 0x34) = 0xffff;
                    *(undefined2 *)((longlong)puVar18 + 0x3a) = 200;
                    *(byte *)((longlong)puVar18 + 0x31) = *(byte *)((longlong)puVar18 + 0x31) | 0x42
                    ;
                    pcVar24 = (char *)FUN_14007ee00(uVar39,(undefined1 *)plVar20[2],0);
                    plVar33[5] = (longlong)pcVar24;
                    if (*(char *)(uVar39 + 99) != '\0') {
                      return 2;
                    }
                    pcVar24[7] = pcVar24[7] | 4;
                    if ((*(uint *)(plVar33 + 8) & 2) != 0) goto LAB_140088365;
                    *(uint *)(plVar33 + 8) = *(uint *)(plVar33 + 8) | 0x80;
                    plVar33[0xd] = (longlong)piVar21;
                    iVar15 = *piVar21;
                    *piVar21 = iVar15 + 1;
                    if ((0 < iVar15) && (*(char *)((longlong)piVar21 + 0x12) == '\x01')) {
                      *(undefined1 *)((longlong)piVar21 + 0x12) = 0;
                    }
                    cVar31 = *pcVar24;
                    pcVar25 = pcVar24;
                    if (1 < (byte)(cVar31 + 0x7bU)) goto LAB_1400876f5;
                    iVar15 = -1;
                    goto LAB_1400875f5;
                  }
                }
                else if ((&DAT_1400fd2b0)[bVar35] !=
                         (&DAT_1400fd2b0)
                         [*(byte *)(*(longlong *)(piVar19 + lVar22 * 0xc + 4) + lVar26)])
                goto LAB_140087298;
                lVar26 = lVar26 + 1;
              } while( true );
            }
LAB_1400872a9:
          } while ((piVar19[1] == 0) && (piVar19 = *(int **)(piVar19 + 2), piVar19 != (int *)0x0));
        }
        if (*plVar33 == 0) {
          plVar20 = plVar33 + 1;
        }
        else {
          plVar20 = (longlong *)(*(longlong *)(*puVar5 + 0x20) + 0x18);
          lVar22 = -0x100000000;
          do {
            lVar22 = lVar22 + 0x100000000;
            lVar26 = *plVar20;
            plVar20 = plVar20 + 4;
          } while (lVar26 != *plVar33);
          plVar20 = (longlong *)(*(longlong *)(*puVar5 + 0x20) + (lVar22 >> 0x1b));
        }
        puVar18 = (undefined8 *)FUN_140011020((longlong *)puVar5,0,pbVar34,*plVar20);
        plVar33[4] = (longlong)puVar18;
        if (puVar18 == (undefined8 *)0x0) {
          return 2;
        }
        if (0xfffe < *(uint *)((longlong)puVar18 + 0x2c)) {
          FUN_1400117e0((longlong *)puVar5);
          plVar33[4] = 0;
          return 2;
        }
        *(uint *)((longlong)puVar18 + 0x2c) = *(uint *)((longlong)puVar18 + 0x2c) + 1;
        if (*(char *)((longlong)puVar18 + 0x3f) != '\x01') {
          if ((*(byte *)(plVar33 + 8) & 4) != 0) {
LAB_140088365:
            FUN_1400117e0((longlong *)puVar5);
            return 2;
          }
          if (*(char *)((longlong)puVar18 + 0x3f) == '\0') goto LAB_14008744c;
        }
        bVar35 = *(byte *)((longlong)param_1 + 0x24);
        iVar15 = FUN_140088650(puVar5,puVar18);
        if (iVar15 != 0) {
          return 2;
        }
        if (*(char *)((longlong)puVar18 + 0x3f) == '\x01') {
          if ((((*(byte *)(plVar33 + 8) & 0x40) != 0) && (puVar18[10] != 0)) &&
             ((*(uint *)(uVar6 + 0x30) >> 7 & 1) < (uint)*(byte *)(puVar18[10] + 0x1d))) {
            FUN_1400117e0((longlong *)puVar5);
          }
        }
        else if (*(char *)((longlong)puVar18 + 0x3f) == '\x02') {
          if (((*(byte *)(uVar6 + 0x33) & 0x80) == 0) &&
             (puVar18[0xc] != *(longlong *)(*(longlong *)(uVar6 + 0x20) + 0x38))) {
            FUN_1400117e0((longlong *)puVar5);
          }
          lVar22 = FUN_14007ee00(uVar6,(undefined1 *)puVar18[8],0);
          plVar33[5] = lVar22;
        }
        uVar2 = *(undefined2 *)((longlong)puVar18 + 0x36);
        *(undefined2 *)((longlong)puVar18 + 0x36) = 0xffff;
        *(undefined2 *)((longlong)param_1 + 0x24) = 1;
        FUN_14007c190(param_1,plVar33[5]);
        *(ushort *)((longlong)param_1 + 0x24) = (ushort)bVar35;
        *(undefined2 *)((longlong)puVar18 + 0x36) = uVar2;
      }
LAB_14008744c:
      bVar35 = *(byte *)(plVar33 + 8);
      goto joined_r0x0001400877fa;
    }
    goto LAB_1400871e0;
  }
LAB_140087805:
  if ((int)puVar5[6] != 0) {
    return 2;
  }
  if (*(char *)(uVar6 + 99) != '\0') {
    return 2;
  }
  uVar23 = FUN_140088ac0((longlong *)puVar5,param_2);
  if ((int)uVar23 != 0) {
    return 2;
  }
  if ((longlong)*piVar7 < 1) {
    uVar16 = 0;
  }
  else {
    uVar16 = 0;
    lVar22 = 0;
    do {
      pcVar24 = *(char **)((longlong)piVar7 + lVar22 + 8);
      cVar31 = *pcVar24;
      if (cVar31 == -0x74) {
        cVar31 = **(char **)(pcVar24 + 0x18);
      }
      if (cVar31 == -0x4d) {
        uVar17 = (uint)*(undefined8 *)(*puVar5 + 0x30) & 0x44;
        lVar22 = 0;
        local_70 = (int *)0x0;
        goto LAB_140087969;
      }
      uVar16 = uVar16 | *(uint *)(pcVar24 + 4);
      lVar22 = lVar22 + 0x20;
    } while ((longlong)*piVar7 * 0x20 != lVar22);
  }
  local_70 = *(int **)(param_2 + 0x20);
LAB_140088396:
  if (local_70 == (int *)0x0) {
    return 0;
  }
  if (*(int *)(uVar6 + 0x90) < *local_70) {
    FUN_1400117e0((longlong *)puVar5);
    return 2;
  }
  if ((uVar16 & 0x200004) == 0) {
    return 0;
  }
  *(byte *)(param_2 + 6) = *(byte *)(param_2 + 6) | 4;
  return 0;
  while (((pcVar25[5] & 0x20U) != 0 && (pcVar25 = *(char **)(pcVar25 + 0x50), *pcVar25 == *pcVar24))
        ) {
LAB_1400875f5:
    piVar21 = *(int **)(pcVar25 + 0x28);
    iVar4 = *piVar21;
    if (0 < (longlong)iVar4) {
      lVar22 = 0;
      do {
        if ((*(longlong *)(piVar21 + lVar22 * 0x1c + 4) == 0) &&
           (*(longlong *)(piVar21 + lVar22 * 0x1c + 6) != 0)) {
          lVar26 = 0;
          do {
            bVar35 = *(byte *)(*(longlong *)(piVar21 + lVar22 * 0x1c + 6) + lVar26);
            if (bVar35 == *(byte *)(*plVar20 + lVar26)) {
              if ((ulonglong)bVar35 == 0) {
                *(undefined8 **)(piVar21 + lVar22 * 0x1c + 10) = puVar18;
                *(int *)((longlong)puVar18 + 0x2c) = *(int *)((longlong)puVar18 + 0x2c) + 1;
                *(byte *)(piVar21 + lVar22 * 0x1c + 0x12) =
                     *(byte *)(piVar21 + lVar22 * 0x1c + 0x12) | 0x20;
                if ((*(uint *)(pcVar25 + 4) & 0x2000) != 0) goto LAB_140088365;
                *(uint *)(pcVar25 + 4) = *(uint *)(pcVar25 + 4) | 0x2000;
                if (iVar15 < 0) {
                  iVar15 = *(int *)((longlong)puVar5 + 0x34);
                  *(int *)((longlong)puVar5 + 0x34) = iVar15 + 1;
                }
                piVar21[lVar22 * 0x1c + 0x13] = iVar15;
                break;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar35] != (&DAT_1400fd2b0)[*(byte *)(*plVar20 + lVar26)])
            break;
            lVar26 = lVar26 + 1;
          } while( true );
        }
        lVar22 = lVar22 + 1;
      } while (lVar22 != iVar4);
    }
  }
LAB_1400876f5:
  plVar20[3] = (longlong)"circular reference: %s";
  uVar39 = puVar5[0x2f];
  puVar5[0x2f] = (ulonglong)piVar19;
  if ((pcVar24[5] & 0x20U) == 0) {
    uVar16 = FUN_14007c190(param_1,(longlong)pcVar24);
  }
  else {
    *(undefined8 *)(pcVar25 + 0x68) = *(undefined8 *)(pcVar24 + 0x68);
    uVar16 = FUN_14007c190(param_1,(longlong)pcVar25);
    pcVar25[0x68] = '\0';
    pcVar25[0x69] = '\0';
    pcVar25[0x6a] = '\0';
    pcVar25[0x6b] = '\0';
    pcVar25[0x6c] = '\0';
    pcVar25[0x6d] = '\0';
    pcVar25[0x6e] = '\0';
    pcVar25[0x6f] = '\0';
  }
  if (uVar16 != 0) {
LAB_14008841e:
    puVar5[0x2f] = uVar39;
    return 2;
  }
  puVar5[0x2f] = (ulonglong)piVar19;
  pcVar25 = pcVar24;
  do {
    pcVar29 = pcVar25;
    pcVar25 = *(char **)(pcVar29 + 0x50);
  } while (pcVar25 != (char *)0x0);
  puVar9 = *(uint **)(pcVar29 + 0x20);
  puVar32 = (uint *)plVar20[1];
  if (puVar32 == (uint *)0x0) {
    puVar32 = puVar9;
  }
  else if ((puVar9 != (uint *)0x0) && (*puVar9 != *puVar32)) {
    FUN_1400117e0((longlong *)puVar5);
    goto LAB_14008841e;
  }
  FUN_140088f80((longlong *)puVar5,puVar32,(undefined2 *)((longlong)puVar18 + 0x36),puVar18 + 1);
  if ((byte)(cVar31 + 0x7bU) < 2) {
    pcVar25 = "multiple recursive references: %s";
    if ((*(uint *)(pcVar24 + 4) & 0x2000) == 0) {
      pcVar25 = "recursive reference in a subquery: %s";
    }
    plVar20[3] = (longlong)pcVar25;
    FUN_14007c190(param_1,(longlong)pcVar24);
  }
  plVar20[3] = 0;
  puVar5[0x2f] = uVar39;
  bVar35 = *(byte *)(plVar33 + 8);
joined_r0x0001400877fa:
  if ((bVar35 & 2) != 0) {
    plVar20 = *(longlong **)(plVar33[4] + 0x10);
joined_r0x000140087465:
    if (plVar20 == (longlong *)0x0) {
      FUN_1400117e0((longlong *)puVar5);
      *(undefined1 *)((longlong)puVar5 + 0x1d) = 1;
      return 2;
    }
    lVar22 = 0;
    do {
      bVar35 = *(byte *)(*plVar20 + lVar22);
      if (bVar35 == *(byte *)(plVar33[0xc] + lVar22)) {
        if ((ulonglong)bVar35 == 0) {
          plVar33[0xd] = (longlong)plVar20;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar35] != (&DAT_1400fd2b0)[*(byte *)(plVar33[0xc] + lVar22)])
      goto LAB_1400874b0;
      lVar22 = lVar22 + 1;
    } while( true );
  }
LAB_1400871e0:
  iVar14 = iVar14 + 1;
  plVar33 = plVar33 + 0xe;
  if (*piVar8 <= iVar14) goto LAB_140087805;
  goto LAB_1400871f5;
LAB_140087298:
  lVar22 = lVar22 + 1;
  if (lVar22 == *piVar19) goto LAB_1400872a9;
  goto LAB_140087252;
LAB_1400874b0:
  plVar20 = (longlong *)plVar20[5];
  goto joined_r0x000140087465;
LAB_1400882e2:
  if (!bVar12) {
LAB_1400882f8:
    if (lVar26 == 0) {
      FUN_1400117e0((longlong *)puVar5);
    }
    else {
      FUN_1400117e0((longlong *)puVar5);
    }
  }
  while (lVar22 = lVar22 + 1, lVar22 < *piVar7) {
LAB_140087969:
    pcVar24 = *(char **)(piVar7 + lVar22 * 8 + 2);
    uVar16 = uVar16 | *(uint *)(pcVar24 + 4);
    if (*pcVar24 == -0x4d) {
      lVar26 = 0;
LAB_1400879d3:
      iVar14 = *piVar8;
      if (0 < iVar14) {
        bVar12 = false;
        local_90 = 0;
        plVar33 = (longlong *)(piVar8 + 2);
LAB_140087a27:
        puVar18 = (undefined8 *)plVar33[3];
        puVar10 = (undefined8 *)plVar33[4];
        if (puVar18 == (undefined8 *)0x0) {
          puVar18 = (undefined8 *)*puVar10;
        }
        if (*(char *)(uVar6 + 99) == '\0') {
          lVar30 = plVar33[5];
          if ((lVar30 == 0) || ((*(byte *)(lVar30 + 5) & 8) == 0)) {
            if (lVar26 != 0) {
              lVar30 = 0;
              do {
                bVar35 = *(byte *)(lVar26 + lVar30);
                if (bVar35 == *(byte *)((longlong)puVar18 + lVar30)) {
                  if ((ulonglong)bVar35 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar35] !=
                         (&DAT_1400fd2b0)[*(byte *)((longlong)puVar18 + lVar30)])
                goto LAB_140087a07;
                lVar30 = lVar30 + 1;
              } while( true );
            }
            if (puVar10[0xc] == 0) {
              local_b0 = (undefined8 *)&DAT_140104ecd;
              sVar3 = *(short *)((longlong)puVar10 + 0x36);
            }
            else {
              plVar20 = (longlong *)(*(longlong *)(uVar6 + 0x20) + 0x18);
              uVar39 = 0xffffffffffffffff;
              do {
                uVar39 = uVar39 + 1;
                lVar30 = *plVar20;
                plVar20 = plVar20 + 4;
              } while (lVar30 != puVar10[0xc]);
              local_b0 = *(undefined8 **)
                          (*(longlong *)(uVar6 + 0x20) + (uVar39 & 0xffffffff) * 0x20);
              sVar3 = *(short *)((longlong)puVar10 + 0x36);
            }
            lVar30 = 0;
          }
          else {
            local_b0 = (undefined8 *)0x0;
            sVar3 = *(short *)((longlong)puVar10 + 0x36);
          }
          if (0 < sVar3) {
            lVar42 = 0;
LAB_140087b5a:
            pbVar34 = *(byte **)(puVar10[1] + lVar42 * 0x18);
            if (lVar30 == 0 || lVar26 == 0) {
LAB_140087c60:
              if (((*(byte *)(param_2 + 6) & 2) != 0) ||
                 ((*(byte *)(puVar10[1] + lVar42 * 0x18 + 0x12) & 2) == 0)) {
                if (local_90 != 0 && lVar26 == 0) {
                  if ((*(byte *)((longlong)plVar33 + 0x3c) & 4) != 0) {
                    lVar36 = 0;
                    do {
                      if (pbVar34 == (byte *)0x0) {
                        cVar31 = '\0';
                      }
                      else {
                        bVar35 = *pbVar34;
                        cVar31 = '\0';
                        if (bVar35 != 0) {
                          pbVar27 = pbVar34;
                          do {
                            pbVar27 = pbVar27 + 1;
                            cVar31 = cVar31 + (&DAT_1400fd2b0)[bVar35];
                            bVar35 = *pbVar27;
                          } while (bVar35 != 0);
                        }
                      }
                      uVar37 = (uint)*(short *)(*(longlong *)(piVar8 + lVar36 * 0x1c + 10) + 0x36);
                      if (0 < (int)uVar37) {
                        plVar20 = *(longlong **)(*(longlong *)(piVar8 + lVar36 * 0x1c + 10) + 8);
                        uVar39 = 0;
                        plVar41 = plVar20;
                        do {
                          if (*(char *)((longlong)plVar41 + 0xe) == cVar31) {
                            lVar40 = 0;
                            do {
                              bVar35 = *(byte *)(*plVar41 + lVar40);
                              if (bVar35 == pbVar34[lVar40]) {
                                if ((ulonglong)bVar35 == 0) {
                                  if ((*(byte *)((longlong)plVar20 + uVar39 * 0x18 + 0x12) & 2) == 0
                                     ) goto LAB_140087b3f;
                                  goto LAB_140087d80;
                                }
                              }
                              else if ((&DAT_1400fd2b0)[bVar35] != (&DAT_1400fd2b0)[pbVar34[lVar40]]
                                      ) break;
                              lVar40 = lVar40 + 1;
                            } while( true );
                          }
                          plVar41 = plVar41 + 3;
                          uVar38 = (int)uVar39 + 1;
                          uVar39 = (ulonglong)uVar38;
                        } while (uVar38 != uVar37);
                      }
LAB_140087d80:
                      lVar36 = lVar36 + 1;
                    } while (lVar36 != local_90);
                  }
                  plVar20 = (longlong *)plVar33[10];
                  if ((plVar20 != (longlong *)0x0) && (0 < (longlong)(int)plVar20[1])) {
                    lVar36 = 0;
LAB_140087cab:
                    lVar40 = 0;
                    do {
                      bVar35 = *(byte *)(*(longlong *)(*plVar20 + lVar36 * 0x10) + lVar40);
                      if (bVar35 == pbVar34[lVar40]) {
                        if ((ulonglong)bVar35 == 0) goto LAB_140087b3f;
                      }
                      else if ((&DAT_1400fd2b0)[bVar35] != (&DAT_1400fd2b0)[pbVar34[lVar40]])
                      goto LAB_140087cf0;
                      lVar40 = lVar40 + 1;
                    } while( true );
                  }
                }
LAB_140087d00:
                if (pbVar34 == (byte *)0x0) {
                  uVar39 = 0;
                }
                else {
                  uVar37 = FUN_1400d1d60((longlong)pbVar34);
                  uVar39 = (ulonglong)(uVar37 & 0x3fffffff);
                }
                pcVar24 = (char *)FUN_14001cfd0(uVar6,(ulonglong)((int)uVar39 + 0x49));
                if (pcVar24 != (char *)0x0) {
                  pcVar24[0] = '\0';
                  pcVar24[1] = '\0';
                  pcVar24[2] = '\0';
                  pcVar24[3] = '\0';
                  pcVar24[4] = '\0';
                  pcVar24[5] = '\0';
                  pcVar24[6] = '\0';
                  pcVar24[7] = '\0';
                  pcVar24[8] = '\0';
                  pcVar24[9] = '\0';
                  pcVar24[10] = '\0';
                  pcVar24[0xb] = '\0';
                  pcVar24[0xc] = '\0';
                  pcVar24[0xd] = '\0';
                  pcVar24[0xe] = '\0';
                  pcVar24[0xf] = '\0';
                  pcVar24[0x30] = '\0';
                  pcVar24[0x31] = '\0';
                  pcVar24[0x32] = '\0';
                  pcVar24[0x33] = '\0';
                  pcVar24[0x34] = '\0';
                  pcVar24[0x35] = '\0';
                  pcVar24[0x36] = '\0';
                  pcVar24[0x37] = '\0';
                  pcVar24[0x38] = '\0';
                  pcVar24[0x39] = '\0';
                  pcVar24[0x3a] = '\0';
                  pcVar24[0x3b] = '\0';
                  pcVar24[0x3c] = '\0';
                  pcVar24[0x3d] = '\0';
                  pcVar24[0x3e] = '\0';
                  pcVar24[0x3f] = '\0';
                  pcVar24[0x20] = '\0';
                  pcVar24[0x21] = '\0';
                  pcVar24[0x22] = '\0';
                  pcVar24[0x23] = '\0';
                  pcVar24[0x24] = '\0';
                  pcVar24[0x25] = '\0';
                  pcVar24[0x26] = '\0';
                  pcVar24[0x27] = '\0';
                  pcVar24[0x28] = '\0';
                  pcVar24[0x29] = '\0';
                  pcVar24[0x2a] = '\0';
                  pcVar24[0x2b] = '\0';
                  pcVar24[0x2c] = '\0';
                  pcVar24[0x2d] = '\0';
                  pcVar24[0x2e] = '\0';
                  pcVar24[0x2f] = '\0';
                  pcVar24[0x10] = '\0';
                  pcVar24[0x11] = '\0';
                  pcVar24[0x12] = '\0';
                  pcVar24[0x13] = '\0';
                  pcVar24[0x14] = '\0';
                  pcVar24[0x15] = '\0';
                  pcVar24[0x16] = '\0';
                  pcVar24[0x17] = '\0';
                  pcVar24[0x18] = '\0';
                  pcVar24[0x19] = '\0';
                  pcVar24[0x1a] = '\0';
                  pcVar24[0x1b] = '\0';
                  pcVar24[0x1c] = '\0';
                  pcVar24[0x1d] = '\0';
                  pcVar24[0x1e] = '\0';
                  pcVar24[0x1f] = '\0';
                  pcVar24[0x40] = '\0';
                  pcVar24[0x41] = '\0';
                  pcVar24[0x42] = '\0';
                  pcVar24[0x43] = '\0';
                  pcVar24[0x44] = '\0';
                  pcVar24[0x45] = '\0';
                  pcVar24[0x46] = '\0';
                  pcVar24[0x47] = '\0';
                  *pcVar24 = ';';
                  pcVar24[0x32] = -1;
                  pcVar24[0x33] = -1;
                  *(char **)(pcVar24 + 8) = pcVar24 + 0x48;
                  if ((int)uVar39 == 0) {
                    uVar39 = 0;
                  }
                  else {
                    FUN_1400d2d90((undefined8 *)(pcVar24 + 0x48),(undefined8 *)pbVar34,uVar39);
                  }
                  pcVar24[uVar39 + 0x48] = '\0';
                  pcVar24[0x28] = '\x01';
                  pcVar24[0x29] = '\0';
                  pcVar24[0x2a] = '\0';
                  pcVar24[0x2b] = '\0';
                }
                if ((uVar17 == 4) || (1 < *piVar8)) {
                  if (puVar18 == (undefined8 *)0x0) {
                    uVar39 = 0;
                  }
                  else {
                    uVar37 = FUN_1400d1d60((longlong)puVar18);
                    uVar39 = (ulonglong)(uVar37 & 0x3fffffff);
                  }
                  pcVar25 = (char *)FUN_14001cfd0(uVar6,(ulonglong)((int)uVar39 + 0x49));
                  if (pcVar25 != (char *)0x0) {
                    pcVar25[0] = '\0';
                    pcVar25[1] = '\0';
                    pcVar25[2] = '\0';
                    pcVar25[3] = '\0';
                    pcVar25[4] = '\0';
                    pcVar25[5] = '\0';
                    pcVar25[6] = '\0';
                    pcVar25[7] = '\0';
                    pcVar25[8] = '\0';
                    pcVar25[9] = '\0';
                    pcVar25[10] = '\0';
                    pcVar25[0xb] = '\0';
                    pcVar25[0xc] = '\0';
                    pcVar25[0xd] = '\0';
                    pcVar25[0xe] = '\0';
                    pcVar25[0xf] = '\0';
                    pcVar25[0x30] = '\0';
                    pcVar25[0x31] = '\0';
                    pcVar25[0x32] = '\0';
                    pcVar25[0x33] = '\0';
                    pcVar25[0x34] = '\0';
                    pcVar25[0x35] = '\0';
                    pcVar25[0x36] = '\0';
                    pcVar25[0x37] = '\0';
                    pcVar25[0x38] = '\0';
                    pcVar25[0x39] = '\0';
                    pcVar25[0x3a] = '\0';
                    pcVar25[0x3b] = '\0';
                    pcVar25[0x3c] = '\0';
                    pcVar25[0x3d] = '\0';
                    pcVar25[0x3e] = '\0';
                    pcVar25[0x3f] = '\0';
                    pcVar25[0x20] = '\0';
                    pcVar25[0x21] = '\0';
                    pcVar25[0x22] = '\0';
                    pcVar25[0x23] = '\0';
                    pcVar25[0x24] = '\0';
                    pcVar25[0x25] = '\0';
                    pcVar25[0x26] = '\0';
                    pcVar25[0x27] = '\0';
                    pcVar25[0x28] = '\0';
                    pcVar25[0x29] = '\0';
                    pcVar25[0x2a] = '\0';
                    pcVar25[0x2b] = '\0';
                    pcVar25[0x2c] = '\0';
                    pcVar25[0x2d] = '\0';
                    pcVar25[0x2e] = '\0';
                    pcVar25[0x2f] = '\0';
                    pcVar25[0x10] = '\0';
                    pcVar25[0x11] = '\0';
                    pcVar25[0x12] = '\0';
                    pcVar25[0x13] = '\0';
                    pcVar25[0x14] = '\0';
                    pcVar25[0x15] = '\0';
                    pcVar25[0x16] = '\0';
                    pcVar25[0x17] = '\0';
                    pcVar25[0x18] = '\0';
                    pcVar25[0x19] = '\0';
                    pcVar25[0x1a] = '\0';
                    pcVar25[0x1b] = '\0';
                    pcVar25[0x1c] = '\0';
                    pcVar25[0x1d] = '\0';
                    pcVar25[0x1e] = '\0';
                    pcVar25[0x1f] = '\0';
                    pcVar25[0x40] = '\0';
                    pcVar25[0x41] = '\0';
                    pcVar25[0x42] = '\0';
                    pcVar25[0x43] = '\0';
                    pcVar25[0x44] = '\0';
                    pcVar25[0x45] = '\0';
                    pcVar25[0x46] = '\0';
                    pcVar25[0x47] = '\0';
                    *pcVar25 = ';';
                    pcVar25[0x32] = -1;
                    pcVar25[0x33] = -1;
                    *(char **)(pcVar25 + 8) = pcVar25 + 0x48;
                    if ((int)uVar39 == 0) {
                      uVar39 = 0;
                    }
                    else {
                      FUN_1400d2d90((undefined8 *)(pcVar25 + 0x48),puVar18,uVar39);
                    }
                    pcVar25[uVar39 + 0x48] = '\0';
                    pcVar25[0x28] = '\x01';
                    pcVar25[0x29] = '\0';
                    pcVar25[0x2a] = '\0';
                    pcVar25[0x2b] = '\0';
                  }
                  pcVar24 = (char *)FUN_14005c270((longlong *)puVar5,0x8c,pcVar25,pcVar24);
                  if (local_b0 != (undefined8 *)0x0) {
                    uVar37 = FUN_1400d1d60((longlong)local_b0);
                    uVar39 = (ulonglong)(uVar37 & 0x3fffffff);
                    pcVar25 = (char *)FUN_14001cfd0(uVar6,uVar39 + 0x49);
                    if (pcVar25 != (char *)0x0) {
                      pcVar25[0] = '\0';
                      pcVar25[1] = '\0';
                      pcVar25[2] = '\0';
                      pcVar25[3] = '\0';
                      pcVar25[4] = '\0';
                      pcVar25[5] = '\0';
                      pcVar25[6] = '\0';
                      pcVar25[7] = '\0';
                      pcVar25[8] = '\0';
                      pcVar25[9] = '\0';
                      pcVar25[10] = '\0';
                      pcVar25[0xb] = '\0';
                      pcVar25[0xc] = '\0';
                      pcVar25[0xd] = '\0';
                      pcVar25[0xe] = '\0';
                      pcVar25[0xf] = '\0';
                      pcVar25[0x30] = '\0';
                      pcVar25[0x31] = '\0';
                      pcVar25[0x32] = '\0';
                      pcVar25[0x33] = '\0';
                      pcVar25[0x34] = '\0';
                      pcVar25[0x35] = '\0';
                      pcVar25[0x36] = '\0';
                      pcVar25[0x37] = '\0';
                      pcVar25[0x38] = '\0';
                      pcVar25[0x39] = '\0';
                      pcVar25[0x3a] = '\0';
                      pcVar25[0x3b] = '\0';
                      pcVar25[0x3c] = '\0';
                      pcVar25[0x3d] = '\0';
                      pcVar25[0x3e] = '\0';
                      pcVar25[0x3f] = '\0';
                      pcVar25[0x20] = '\0';
                      pcVar25[0x21] = '\0';
                      pcVar25[0x22] = '\0';
                      pcVar25[0x23] = '\0';
                      pcVar25[0x24] = '\0';
                      pcVar25[0x25] = '\0';
                      pcVar25[0x26] = '\0';
                      pcVar25[0x27] = '\0';
                      pcVar25[0x28] = '\0';
                      pcVar25[0x29] = '\0';
                      pcVar25[0x2a] = '\0';
                      pcVar25[0x2b] = '\0';
                      pcVar25[0x2c] = '\0';
                      pcVar25[0x2d] = '\0';
                      pcVar25[0x2e] = '\0';
                      pcVar25[0x2f] = '\0';
                      pcVar25[0x10] = '\0';
                      pcVar25[0x11] = '\0';
                      pcVar25[0x12] = '\0';
                      pcVar25[0x13] = '\0';
                      pcVar25[0x14] = '\0';
                      pcVar25[0x15] = '\0';
                      pcVar25[0x16] = '\0';
                      pcVar25[0x17] = '\0';
                      pcVar25[0x18] = '\0';
                      pcVar25[0x19] = '\0';
                      pcVar25[0x1a] = '\0';
                      pcVar25[0x1b] = '\0';
                      pcVar25[0x1c] = '\0';
                      pcVar25[0x1d] = '\0';
                      pcVar25[0x1e] = '\0';
                      pcVar25[0x1f] = '\0';
                      pcVar25[0x40] = '\0';
                      pcVar25[0x41] = '\0';
                      pcVar25[0x42] = '\0';
                      pcVar25[0x43] = '\0';
                      pcVar25[0x44] = '\0';
                      pcVar25[0x45] = '\0';
                      pcVar25[0x46] = '\0';
                      pcVar25[0x47] = '\0';
                      *pcVar25 = ';';
                      pcVar25[0x32] = -1;
                      pcVar25[0x33] = -1;
                      *(char **)(pcVar25 + 8) = pcVar25 + 0x48;
                      if (uVar39 != 0) {
                        FUN_1400d2d90((undefined8 *)(pcVar25 + 0x48),local_b0,uVar39);
                      }
                      pcVar25[uVar39 + 0x48] = '\0';
                      pcVar25[0x28] = '\x01';
                      pcVar25[0x29] = '\0';
                      pcVar25[0x2a] = '\0';
                      pcVar25[0x2b] = '\0';
                    }
                    pcVar24 = (char *)FUN_14005c270((longlong *)puVar5,0x8c,pcVar25,pcVar24);
                  }
                  if (uVar17 == 4) {
                    pbVar27 = (byte *)FUN_140011980();
                    pbVar34 = pbVar27;
                  }
                  else {
                    pbVar27 = (byte *)0x0;
                  }
                  if (local_70 == (int *)0x0) goto LAB_140087efa;
LAB_140088000:
                  iVar14 = *local_70;
                  lVar36 = (longlong)iVar14;
                  if (iVar14 < local_70[1]) {
                    *local_70 = iVar14 + 1;
                    piVar19 = local_70 + lVar36 * 8 + 4;
                    piVar19[0] = 0;
                    piVar19[1] = 0;
                    piVar19[2] = 0;
                    piVar19[3] = 0;
                    (local_70 + lVar36 * 8 + 8)[0] = 0;
                    (local_70 + lVar36 * 8 + 8)[1] = 0;
                    *(char **)(local_70 + lVar36 * 8 + 2) = pcVar24;
                  }
                  else {
                    local_70 = FUN_1400b0150(*puVar5,local_70,pcVar24);
                  }
                }
                else {
                  pbVar27 = (byte *)0x0;
                  if (local_70 != (int *)0x0) goto LAB_140088000;
LAB_140087efa:
                  local_70 = (int *)FUN_1400b0080(*puVar5,pcVar24);
                }
                if (pbVar34 == (byte *)0x0) {
                  if (local_70 != (int *)0x0) {
                    iVar14 = *local_70;
                    puVar28 = (undefined8 *)0x0;
                    goto LAB_1400880b1;
                  }
                }
                else if (local_70 != (int *)0x0) {
                  uVar37 = FUN_1400d1d60((longlong)pbVar34);
                  uVar39 = (ulonglong)(uVar37 & 0x3fffffff);
                  iVar14 = *local_70;
                  puVar28 = FUN_14001cfd0(*puVar5,uVar39 + 1);
                  if (puVar28 == (undefined8 *)0x0) {
                    puVar28 = (undefined8 *)0x0;
                  }
                  else {
                    FUN_1400d2d90(puVar28,(undefined8 *)pbVar34,uVar39);
                    *(undefined1 *)((longlong)puVar28 + uVar39) = 0;
                  }
LAB_1400880b1:
                  *(undefined8 **)(local_70 + (longlong)iVar14 * 8 + -4) = puVar28;
                  if (((*(byte *)(param_2 + 5) & 8) != 0) &&
                     (*(byte *)((longlong)puVar5 + 0x10c) < 2)) {
                    lVar36 = (longlong)*local_70;
                    puVar28 = *(undefined8 **)(local_70 + lVar36 * 8 + -4);
                    if (puVar28 != (undefined8 *)0x0) {
                      if (uVar6 == 0) {
LAB_14008812d:
                        if (DAT_14011ca28 != 0) {
                          iVar14 = (*DAT_14011ca60)(puVar28);
                          DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
                          DAT_14011e7e8 = DAT_14011e7e8 + -1;
                        }
                        (*DAT_14011ca50)(puVar28);
                      }
                      else if (*(longlong *)(uVar6 + 0x300) == 0) {
                        if (*(undefined8 **)(uVar6 + 0x1f0) <= puVar28) goto LAB_14008812d;
                        if (puVar28 < *(undefined8 **)(uVar6 + 0x1e0)) {
                          if (puVar28 < *(undefined8 **)(uVar6 + 0x1e8)) goto LAB_14008812d;
                          *puVar28 = *(undefined8 *)(uVar6 + 0x1c8);
                          *(undefined8 **)(uVar6 + 0x1c8) = puVar28;
                        }
                        else {
                          *puVar28 = *(undefined8 *)(uVar6 + 0x1d8);
                          *(undefined8 **)(uVar6 + 0x1d8) = puVar28;
                        }
                      }
                      else {
                        FUN_14001cf80(uVar6,(ulonglong)puVar28);
                      }
                    }
                    if (lVar30 == 0) {
                      puVar28 = (undefined8 *)FUN_140011980();
                    }
                    else {
                      puVar11 = *(undefined8 **)
                                 (*(longlong *)(lVar30 + 0x20) + 0x10 + lVar42 * 0x20);
                      if (puVar11 == (undefined8 *)0x0) {
                        puVar28 = (undefined8 *)0x0;
                      }
                      else {
                        lVar40 = FUN_1400d1d60((longlong)puVar11);
                        uVar39 = lVar40 + 1;
                        if (uVar6 == 0) {
                          puVar28 = (undefined8 *)FUN_140002c10(uVar39);
                        }
                        else {
                          puVar28 = FUN_14001cfd0(uVar6,uVar39);
                        }
                        if (puVar28 == (undefined8 *)0x0) {
                          puVar28 = (undefined8 *)0x0;
                        }
                        else {
                          FUN_1400d2d90(puVar28,puVar11,uVar39);
                        }
                      }
                    }
                    *(undefined8 **)(local_70 + lVar36 * 8 + -4) = puVar28;
                    local_70[lVar36 * 8 + -1] = local_70[lVar36 * 8 + -1] & 0xfffffffcU | 2;
                  }
                }
                bVar12 = true;
                if (pbVar27 != (byte *)0x0) {
                  if (uVar6 == 0) {
LAB_140088259:
                    if (DAT_14011ca28 != 0) {
                      iVar14 = (*DAT_14011ca60)(pbVar27);
                      DAT_14011e7a0 = DAT_14011e7a0 - iVar14;
                      DAT_14011e7e8 = DAT_14011e7e8 + -1;
                    }
                    (*DAT_14011ca50)(pbVar27);
                  }
                  else if (*(longlong *)(uVar6 + 0x300) == 0) {
                    if (*(byte **)(uVar6 + 0x1f0) <= pbVar27) goto LAB_140088259;
                    if (pbVar27 < *(byte **)(uVar6 + 0x1e0)) {
                      if (pbVar27 < *(byte **)(uVar6 + 0x1e8)) goto LAB_140088259;
                      *(undefined8 *)pbVar27 = *(undefined8 *)(uVar6 + 0x1c8);
                      *(byte **)(uVar6 + 0x1c8) = pbVar27;
                    }
                    else {
                      *(undefined8 *)pbVar27 = *(undefined8 *)(uVar6 + 0x1d8);
                      *(byte **)(uVar6 + 0x1d8) = pbVar27;
                    }
                  }
                  else {
                    FUN_14001cf80(uVar6,(ulonglong)pbVar27);
                  }
                }
              }
            }
            else if ((*(uint *)(*(longlong *)(lVar30 + 0x20) + 0x1c + lVar42 * 0x20) & 3) == 2) {
              pcVar24 = *(char **)(*(longlong *)(lVar30 + 0x20) + lVar42 * 0x20 + 0x10);
              do {
                pcVar25 = pcVar24 + 1;
                cVar31 = *pcVar24;
                if (cVar31 == '\0') break;
                pcVar24 = pcVar25;
              } while (cVar31 != '.');
              uVar37 = 1;
              for (lVar36 = 0; (pcVar25[lVar36] != '\0' && (pcVar25[lVar36] != '.'));
                  lVar36 = lVar36 + 1) {
                uVar37 = uVar37 + 1;
              }
              if (lVar36 != 0) {
                lVar40 = 0;
                do {
                  if ((ulonglong)(byte)pcVar25[lVar40] == 0) {
                    cVar1 = (&DAT_1400fd2b0)[*(byte *)(lVar26 + lVar40)];
                    cVar31 = '\0';
LAB_140087c33:
                    if (cVar31 != cVar1) goto LAB_140087b48;
                    break;
                  }
                  cVar31 = (&DAT_1400fd2b0)[(byte)pcVar25[lVar40]];
                  cVar1 = (&DAT_1400fd2b0)[*(byte *)(lVar26 + lVar40)];
                  if (cVar31 != cVar1) goto LAB_140087c33;
                  uVar37 = uVar37 - 1;
                  lVar40 = lVar40 + 1;
                } while (1 < uVar37);
              }
              if (*(char *)(lVar26 + lVar36) == '\0') goto LAB_140087c60;
            }
            goto LAB_140087b48;
          }
          goto LAB_140087a07;
        }
        goto LAB_1400882e2;
      }
      goto LAB_1400882f8;
    }
    if ((*pcVar24 == -0x74) && (**(char **)(pcVar24 + 0x18) == -0x4d)) {
      lVar26 = *(longlong *)(*(longlong *)(pcVar24 + 0x10) + 8);
      goto LAB_1400879d3;
    }
    piVar19 = piVar7 + lVar22 * 8 + 2;
    if (local_70 == (int *)0x0) {
      local_70 = (int *)FUN_1400b0080(*puVar5,pcVar24);
LAB_14008831c:
      if (local_70 != (int *)0x0) goto LAB_140087915;
      local_70 = (int *)0x0;
    }
    else {
      iVar14 = *local_70;
      lVar26 = (longlong)iVar14;
      if (local_70[1] <= iVar14) {
        local_70 = FUN_1400b0150(*puVar5,local_70,pcVar24);
        goto LAB_14008831c;
      }
      *local_70 = iVar14 + 1;
      piVar21 = local_70 + lVar26 * 8 + 4;
      piVar21[0] = 0;
      piVar21[1] = 0;
      piVar21[2] = 0;
      piVar21[3] = 0;
      (local_70 + lVar26 * 8 + 8)[0] = 0;
      (local_70 + lVar26 * 8 + 8)[1] = 0;
      *(char **)(local_70 + lVar26 * 8 + 2) = pcVar24;
LAB_140087915:
      lVar26 = (longlong)*local_70;
      *(undefined8 *)(local_70 + lVar26 * 8 + -4) = *(undefined8 *)(piVar19 + 2);
      local_70[lVar26 * 8 + -1] = local_70[lVar26 * 8 + -1] & 0xfffffffcU | piVar19[5] & 3U;
      piVar19[2] = 0;
      piVar19[3] = 0;
    }
    piVar19[0] = 0;
    piVar19[1] = 0;
  }
  FUN_140055d40(uVar6,piVar7);
  *(int **)(param_2 + 0x20) = local_70;
  goto LAB_140088396;
LAB_140087b3f:
  bVar12 = true;
LAB_140087b48:
  lVar42 = lVar42 + 1;
  if (*(short *)((longlong)puVar10 + 0x36) <= lVar42) goto LAB_1400879f5;
  goto LAB_140087b5a;
LAB_140087cf0:
  lVar36 = lVar36 + 1;
  if (lVar36 == (int)plVar20[1]) goto LAB_140087d00;
  goto LAB_140087cab;
LAB_1400879f5:
  iVar14 = *piVar8;
LAB_140087a07:
  local_90 = local_90 + 1;
  plVar33 = plVar33 + 0xe;
  if (iVar14 <= local_90) goto LAB_1400882e2;
  goto LAB_140087a27;
}

