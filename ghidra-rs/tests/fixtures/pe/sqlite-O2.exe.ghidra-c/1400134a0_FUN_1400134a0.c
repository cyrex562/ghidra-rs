
/* WARNING: Removing unreachable block (ram,0x000140013887) */

uint FUN_1400134a0(longlong *param_1,double *param_2,double *param_3,double *param_4,
                  undefined8 *param_5)

{
  byte *pbVar1;
  int *piVar2;
  char cVar3;
  ushort uVar4;
  uint uVar5;
  double dVar6;
  longlong *plVar7;
  bool bVar8;
  undefined2 uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  double *pdVar13;
  double dVar14;
  longlong lVar15;
  undefined8 *puVar16;
  double *pdVar17;
  char *pcVar18;
  double *pdVar19;
  double *pdVar20;
  double *pdVar21;
  longlong lVar22;
  ulonglong uVar23;
  double *pdVar24;
  longlong lVar25;
  double *local_60;
  double *local_50;
  double *local_48;
  
  local_48 = (double *)0x0;
  if (param_1 == (longlong *)0x0) {
    pcVar18 = "NULL";
  }
  else {
    cVar3 = *(char *)((longlong)param_1 + 0x6d);
    if (cVar3 != -0x46) {
      if (cVar3 == 'v') {
        pdVar17 = (double *)&DAT_1400fd294;
        if (param_2 != (double *)0x0) {
          pdVar17 = param_2;
        }
        *(undefined4 *)(param_1 + 10) = 0;
        pdVar19 = param_3;
        pdVar20 = param_4;
        if (param_1[0x32] != 0) {
          param_2 = (double *)0x0;
          FUN_140020a40(param_1,0);
        }
        do {
          while( true ) {
            if (*(char *)pdVar17 == '\0') {
              uVar10 = 0;
              goto LAB_140013a99;
            }
            pdVar19 = (double *)0xffffffff;
            pdVar20 = (double *)0x80;
            uVar10 = FUN_140013f30(param_1,(longlong *)pdVar17,0xffffffff,0x80,0,&local_48,
                                   (longlong *)&local_50);
            param_2 = pdVar17;
            if (uVar10 != 0) goto LAB_140013a99;
            if (local_48 != (double *)0x0) break;
            pdVar17 = local_50;
          }
          pdVar13 = (double *)0x0;
          bVar8 = false;
          pdVar21 = (double *)0x0;
          local_60 = (double *)0x0;
          pdVar24 = local_48;
          do {
            uVar10 = FUN_140008ab0(pdVar24,pdVar17,(double)pdVar19,(longlong *)pdVar20);
            if (param_3 != (double *)0x0) {
              if (uVar10 == 100) {
                pdVar20 = pdVar13;
                if (!bVar8) goto LAB_14001362c;
LAB_140013771:
                if ((int)pdVar21 == 0) {
                  pdVar17 = (double *)0x0;
                }
                else {
                  lVar22 = 0;
                  lVar25 = 0;
                  uVar23 = 0;
                  pdVar20 = pdVar13;
                  do {
                    lVar15 = FUN_14000e880(pdVar24,uVar23 & 0xffffffff);
                    *(longlong *)((longlong)pdVar13 + lVar22 + (longlong)pdVar21 * 8) = lVar15;
                    if (lVar15 == 0 && pdVar24 != (double *)0x0) {
                      if ((pdVar24[0x15] == 0.0) || (*(ushort *)(pdVar24 + 0x19) <= uVar23)) {
                        plVar7 = (longlong *)*pdVar24;
                        *(undefined4 *)(plVar7 + 10) = 0x19;
                        FUN_140020a40(plVar7,0x19);
                        puVar16 = &DAT_1400fff00;
                      }
                      else {
                        puVar16 = (undefined8 *)((longlong)pdVar24[0x15] + lVar25);
                      }
                      uVar4 = *(ushort *)(puVar16 + 1);
                      uVar5 = *(uint *)(pdVar24 + 7);
                      param_2 = (double *)(ulonglong)uVar5;
                      if ((uVar5 != 0) || (uVar12 = 0, *(char *)((longlong)*pdVar24 + 99) != '\0'))
                      {
                        uVar12 = FUN_1400303b0((longlong *)*pdVar24,uVar5);
                      }
                      *(uint *)(pdVar24 + 7) = uVar12;
                      if ((0xaaaaaaaaaaaaaaaaU >> (uVar4 & 0x3f) & 1) == 0) {
                        uVar10 = 100;
                        if ((*(char *)((longlong)param_1 + 99) == '\0') &&
                           (*(char *)((longlong)param_1 + 100) == '\0')) {
                          *(undefined1 *)((longlong)param_1 + 99) = 1;
                          if (0 < *(int *)((longlong)param_1 + 0xe4)) {
                            *(undefined4 *)(param_1 + 0x33) = 1;
                          }
                          *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
                          *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
                          if (param_1[0x2c] != 0) {
                            *(undefined4 *)(param_1[0x2c] + 0x18) = 7;
                          }
                        }
                        goto LAB_140013aa8;
                      }
                    }
                    uVar23 = uVar23 + 1;
                    lVar25 = lVar25 + 0x38;
                    lVar22 = lVar22 + 8;
                  } while ((longlong)pdVar21 * 8 != lVar22);
                  pdVar17 = pdVar21;
                }
                local_60 = pdVar13 + (longlong)pdVar21;
                local_60[(longlong)pdVar17] = 0.0;
              }
              else {
                if (((uVar10 != 0x65) || (bVar8)) ||
                   ((*(byte *)((longlong)param_1 + 0x31) & 1) == 0)) break;
LAB_14001362c:
                if (pdVar24 == (double *)0x0) {
                  pdVar21 = (double *)0x0;
                }
                else {
                  pdVar21 = (double *)(ulonglong)*(ushort *)(pdVar24 + 0x19);
                }
                param_2 = (double *)(ulonglong)((int)pdVar21 << 4 | 8);
                pdVar13 = (double *)FUN_14001cfd0((longlong)param_1,(ulonglong)param_2);
                if (pdVar13 == (double *)0x0) goto LAB_140013a9d;
                if ((int)pdVar21 != 0) {
                  lVar22 = 8;
                  pdVar17 = (double *)0x0;
                  do {
                    if (pdVar17 < (double *)(ulonglong)*(ushort *)(pdVar24 + 0x19)) {
                      dVar6 = *pdVar24;
                      dVar14 = pdVar24[0x14];
                      if (dVar14 == 0.0) {
LAB_140013720:
                        dVar14 = 0.0;
                        cVar3 = *(char *)((longlong)dVar6 + 99);
                      }
                      else if (((~*(uint *)((longlong)dVar14 + lVar22) & 0x202) == 0) &&
                              (*(char *)((longlong)dVar14 + 2 + lVar22) == '\x01')) {
                        dVar14 = *(double *)((longlong)dVar14 + 8 + lVar22);
                        cVar3 = *(char *)((longlong)dVar6 + 99);
                      }
                      else {
                        if ((*(uint *)((longlong)dVar14 + lVar22) & 1) != 0) goto LAB_140013720;
                        dVar14 = (double)FUN_140033110((ulonglong *)((longlong)dVar14 + lVar22 + -8)
                                                       ,1);
                        cVar3 = *(char *)((longlong)dVar6 + 99);
                      }
                      if (cVar3 != '\0') {
                        if (*(int *)((longlong)dVar6 + 0xe4) == 0) {
                          *(undefined1 *)((longlong)dVar6 + 99) = 0;
                          *(undefined4 *)((longlong)dVar6 + 0x198) = 0;
                          piVar2 = (int *)((longlong)dVar6 + 0x1a0);
                          *piVar2 = *piVar2 + -1;
                          if (*piVar2 == 0) {
                            uVar9 = *(undefined2 *)((longlong)dVar6 + 0x1a6);
                          }
                          else {
                            uVar9 = 0;
                          }
                          *(undefined2 *)((longlong)dVar6 + 0x1a4) = uVar9;
                        }
                        goto LAB_140013690;
                      }
                    }
                    else {
LAB_140013690:
                      dVar14 = 0.0;
                    }
                    pdVar13[(longlong)pdVar17] = dVar14;
                    pdVar17 = (double *)((longlong)pdVar17 + 1);
                    lVar22 = lVar22 + 0x38;
                  } while (pdVar21 != pdVar17);
                }
                if (uVar10 == 100) goto LAB_140013771;
              }
              pdVar17 = pdVar21;
              pdVar19 = local_60;
              pdVar20 = pdVar13;
              iVar11 = (*(code *)param_3)(param_4);
              pdVar24 = local_48;
              bVar8 = true;
              if (iVar11 != 0) {
                if ((*(int *)((longlong)local_48 + 0x24) == 0x319c2973) ||
                   (*(int *)((longlong)local_48 + 0x24) == 0x2df20da3)) {
                  FUN_14000ce70((longlong *)local_48,pdVar17,(longlong)pdVar19,(longlong *)pdVar20);
                }
                FUN_1400302c0((longlong *)pdVar24);
                local_48 = (double *)0x0;
                *(undefined4 *)(param_1 + 10) = 4;
                uVar10 = 4;
                FUN_140020a40(param_1,4);
                goto LAB_140013ada;
              }
            }
          } while (uVar10 == 100);
          if ((*(int *)((longlong)pdVar24 + 0x24) == 0x319c2973) ||
             (uVar10 = 0, *(int *)((longlong)pdVar24 + 0x24) == 0x2df20da3)) {
            uVar10 = FUN_14000ce70((longlong *)pdVar24,pdVar17,(longlong)pdVar19,(longlong *)pdVar20
                                  );
          }
          FUN_1400302c0((longlong *)pdVar24);
          local_48 = (double *)0x0;
          pdVar24 = (double *)((longlong)local_50 + -1);
          do {
            pbVar1 = (byte *)((longlong)pdVar24 + 1);
            pdVar24 = (double *)((longlong)pdVar24 + 1);
          } while (((&DAT_1400fd560)[*pbVar1] & 1) != 0);
          param_2 = pdVar17;
          if (pdVar13 != (double *)0x0) {
            if (param_1[0x60] == 0) {
              if (pdVar13 < (double *)param_1[0x3e]) {
                param_2 = pdVar13;
                if (pdVar13 < (double *)param_1[0x3c]) {
                  if (pdVar13 < (double *)param_1[0x3d]) goto LAB_14001391a;
                  *pdVar13 = (double)param_1[0x39];
                  param_1[0x39] = (longlong)pdVar13;
                }
                else {
                  *pdVar13 = (double)param_1[0x3b];
                  param_1[0x3b] = (longlong)pdVar13;
                }
              }
              else {
LAB_14001391a:
                if (DAT_14011ca28 != 0) {
                  iVar11 = (*DAT_14011ca60)(pdVar13);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)();
                param_2 = pdVar13;
              }
            }
            else {
              FUN_14001cf80((longlong)param_1,(ulonglong)pdVar13);
              param_2 = pdVar13;
            }
          }
          pdVar17 = pdVar24;
        } while (uVar10 == 0);
LAB_140013a99:
        pdVar24 = local_48;
LAB_140013a9d:
        if (pdVar24 != (double *)0x0) {
          pdVar13 = (double *)0x0;
LAB_140013aa8:
          if ((*(int *)((longlong)pdVar24 + 0x24) == 0x319c2973) ||
             (*(int *)((longlong)pdVar24 + 0x24) == 0x2df20da3)) {
            FUN_14000ce70((longlong *)pdVar24,param_2,(longlong)pdVar19,(longlong *)pdVar20);
          }
          FUN_1400302c0((longlong *)pdVar24);
          if (pdVar13 != (double *)0x0) {
LAB_140013ada:
            if (param_1[0x60] == 0) {
              if (pdVar13 < (double *)param_1[0x3e]) {
                if ((double *)param_1[0x3c] <= pdVar13) {
                  *pdVar13 = (double)param_1[0x3b];
                  param_1[0x3b] = (longlong)pdVar13;
                  goto LAB_140013b61;
                }
                if ((double *)param_1[0x3d] <= pdVar13) {
                  *pdVar13 = (double)param_1[0x39];
                  param_1[0x39] = (longlong)pdVar13;
                  goto LAB_140013b61;
                }
              }
              if (DAT_14011ca28 != 0) {
                iVar11 = (*DAT_14011ca60)(pdVar13);
                DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
                DAT_14011e7e8 = DAT_14011e7e8 + -1;
              }
              (*DAT_14011ca50)(pdVar13);
            }
            else {
              FUN_14001cf80((longlong)param_1,(ulonglong)pdVar13);
            }
          }
        }
LAB_140013b61:
        if ((uVar10 == 0) && (*(char *)((longlong)param_1 + 99) == '\0')) {
          uVar10 = 0;
        }
        else {
          uVar23 = (ulonglong)uVar10;
          uVar10 = FUN_1400303b0(param_1,uVar10);
          if ((param_5 != (undefined8 *)0x0) && (uVar10 != 0)) {
            pcVar18 = FUN_140013c40((longlong)param_1,uVar23,pdVar19,pdVar20);
            if (pcVar18 != (char *)0x0) {
              lVar22 = FUN_1400d1d60((longlong)pcVar18);
              puVar16 = (undefined8 *)FUN_140002c10(lVar22 + 1U);
              if (puVar16 != (undefined8 *)0x0) {
                FUN_1400d2d90(puVar16,(undefined8 *)pcVar18,lVar22 + 1U);
                *param_5 = puVar16;
                return uVar10;
              }
            }
            *param_5 = 0;
            *(undefined4 *)(param_1 + 10) = 7;
            FUN_140020a40(param_1,7);
            return 7;
          }
        }
        if (param_5 == (undefined8 *)0x0) {
          return uVar10;
        }
        *param_5 = 0;
        return uVar10;
      }
      if (cVar3 != 'm') {
        pcVar18 = "invalid";
        goto LAB_14001398a;
      }
    }
    pcVar18 = "unopened";
  }
LAB_14001398a:
  FUN_140005f90(0x15,(undefined1 (*) [16])"API call with %s database connection pointer",
                (double)pcVar18,param_4);
  FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x1f0bb);
  return 0x15;
}

