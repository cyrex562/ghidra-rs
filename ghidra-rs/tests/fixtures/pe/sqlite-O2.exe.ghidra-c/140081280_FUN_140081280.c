
void FUN_140081280(ulonglong *param_1,longlong param_2)

{
  byte bVar1;
  byte bVar2;
  longlong *plVar3;
  undefined8 *puVar4;
  short sVar5;
  int iVar6;
  uint uVar7;
  undefined1 *puVar8;
  char *pcVar9;
  uint *puVar10;
  undefined1 (*pauVar11) [16];
  ulonglong uVar12;
  longlong lVar13;
  longlong *plVar14;
  longlong lVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  ushort uVar20;
  short *psVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  short *psVar24;
  ulonglong local_48;
  
  uVar12 = *param_1;
  plVar3 = (longlong *)param_1[2];
  if ((*(byte *)(uVar12 + 200) & 2) == 0) {
    sVar5 = *(short *)(param_2 + 0x36);
    if (0 < sVar5) {
      lVar13 = 8;
      lVar15 = 0;
      do {
        lVar18 = *(longlong *)(param_2 + 8);
        if (((*(byte *)(lVar18 + 10 + lVar13) & 1) != 0) &&
           ((*(uint *)(lVar18 + lVar13) & 0xf) == 0)) {
          *(uint *)(lVar18 + lVar13) = *(uint *)(lVar18 + lVar13) | 2;
          sVar5 = *(short *)(param_2 + 0x36);
        }
        lVar15 = lVar15 + 1;
        lVar13 = lVar13 + 0x18;
      } while (lVar15 < sVar5);
    }
    *(byte *)(param_2 + 0x31) = *(byte *)(param_2 + 0x31) | 8;
  }
  iVar6 = (int)param_1[0x16];
  if (iVar6 != 0) {
    if (iVar6 < 0) {
      iVar6 = (int)plVar3[0x13] + -1;
    }
    if (*(char *)(*plVar3 + 99) == '\0') {
      puVar8 = (undefined1 *)((longlong)iVar6 * 0x18 + plVar3[0x12]);
    }
    else {
      puVar8 = &DAT_14011eb68;
    }
    *(undefined4 *)(puVar8 + 0xc) = 2;
  }
  if ((longlong)*(short *)(param_2 + 0x34) < 0) {
    for (lVar13 = *(longlong *)(param_2 + 0x10); lVar13 != 0; lVar13 = *(longlong *)(lVar13 + 0x28))
    {
      if ((*(uint *)(lVar13 + 100) & 3) == 2) goto LAB_1400813aa;
    }
    lVar13 = 0;
LAB_1400813aa:
    uVar20 = *(ushort *)(lVar13 + 0x5e);
    uVar7 = 1;
    if (1 < uVar20) {
      lVar15 = *(longlong *)(lVar13 + 8);
      uVar7 = 1;
      uVar22 = 1;
      do {
        if (0 < (int)uVar7) {
          uVar16 = 0;
          do {
            if (*(short *)(lVar15 + uVar16 * 2) == *(short *)(lVar15 + uVar22 * 2)) {
              lVar18 = 0;
              do {
                bVar1 = *(byte *)(*(longlong *)(*(longlong *)(lVar13 + 0x40) + uVar16 * 8) + lVar18)
                ;
                bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar13 + 0x40) + uVar22 * 8) + lVar18)
                ;
                if (bVar1 == bVar2) {
                  if ((ulonglong)bVar1 == 0) {
                    *(short *)(lVar13 + 0x60) = *(short *)(lVar13 + 0x60) + -1;
                    goto LAB_140081428;
                  }
                }
                else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
                lVar18 = lVar18 + 1;
              } while( true );
            }
            uVar16 = uVar16 + 1;
          } while (uVar16 != uVar7);
        }
        lVar18 = (longlong)(int)uVar7;
        *(undefined8 *)(*(longlong *)(lVar13 + 0x40) + lVar18 * 8) =
             *(undefined8 *)(*(longlong *)(lVar13 + 0x40) + uVar22 * 8);
        *(undefined1 *)(*(longlong *)(lVar13 + 0x38) + lVar18) =
             *(undefined1 *)(*(longlong *)(lVar13 + 0x38) + uVar22);
        lVar15 = *(longlong *)(lVar13 + 8);
        uVar7 = uVar7 + 1;
        *(undefined2 *)(lVar15 + lVar18 * 2) = *(undefined2 *)(lVar15 + uVar22 * 2);
        uVar20 = *(ushort *)(lVar13 + 0x5e);
LAB_140081428:
        uVar22 = uVar22 + 1;
      } while (uVar22 < uVar20);
    }
    *(short *)(lVar13 + 0x5e) = (short)uVar7;
LAB_140081542:
    uVar7 = *(uint *)(lVar13 + 100);
    *(uint *)(lVar13 + 100) = uVar7 | 0x20;
    if ((*(byte *)(uVar12 + 200) & 2) == 0) {
      *(uint *)(lVar13 + 100) = uVar7 | 0x28;
    }
    uVar20 = *(ushort *)(lVar13 + 0x5e);
    uVar22 = (ulonglong)uVar20;
    *(ushort *)(lVar13 + 0x60) = uVar20;
    if (plVar3 != (longlong *)0x0) {
      iVar6 = *(int *)(lVar13 + 0x58);
      if (iVar6 != 0) {
        if (iVar6 < 0) {
          iVar6 = (int)plVar3[0x13] + -1;
        }
        if (*(char *)(*plVar3 + 99) == '\0') {
          puVar8 = (undefined1 *)((longlong)iVar6 * 0x18 + plVar3[0x12]);
        }
        else {
          puVar8 = &DAT_14011eb68;
        }
        *puVar8 = 0xb;
      }
    }
    *(undefined4 *)(lVar13 + 0x58) = *(undefined4 *)(param_2 + 0x28);
    lVar15 = *(longlong *)(param_2 + 0x10);
    if (lVar15 != 0) {
      do {
        if ((*(uint *)(lVar15 + 100) & 3) != 2) {
          if (uVar22 != 0) {
            iVar6 = 0;
            uVar16 = 0;
            do {
              if ((ulonglong)*(ushort *)(lVar15 + 0x5e) != 0) {
                uVar17 = 0;
                do {
                  if (*(short *)(*(longlong *)(lVar15 + 8) + uVar17 * 2) ==
                      *(short *)(*(longlong *)(lVar13 + 8) + uVar16 * 2)) {
                    lVar18 = 0;
                    do {
                      bVar1 = *(byte *)(*(longlong *)(*(longlong *)(lVar15 + 0x40) + uVar17 * 8) +
                                       lVar18);
                      bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar13 + 0x40) + uVar16 * 8) +
                                       lVar18);
                      if (bVar1 == bVar2) {
                        if ((ulonglong)bVar1 == 0) goto LAB_1400816b3;
                      }
                      else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
                      lVar18 = lVar18 + 1;
                    } while( true );
                  }
                  uVar17 = uVar17 + 1;
                } while (uVar17 != *(ushort *)(lVar15 + 0x5e));
              }
              iVar6 = iVar6 + 1;
LAB_1400816b3:
              uVar16 = uVar16 + 1;
            } while (uVar16 != uVar22);
            if (iVar6 != 0) {
              uVar7 = iVar6 + (uint)*(ushort *)(lVar15 + 0x5e);
              if ((int)(uint)*(ushort *)(lVar15 + 0x60) < (int)uVar7) {
                pauVar11 = (undefined1 (*) [16])FUN_14001cfd0(uVar12,(longlong)(int)(uVar7 * 0xd));
                if (pauVar11 == (undefined1 (*) [16])0x0) {
                  return;
                }
                FUN_1400d1de0(pauVar11,0,(longlong)(int)(uVar7 * 0xd));
                uVar16 = (ulonglong)uVar7;
                FUN_1400d2d90((undefined8 *)pauVar11,*(undefined8 **)(lVar15 + 0x40),
                              (ulonglong)*(ushort *)(lVar15 + 0x60) << 3);
                *(undefined1 (**) [16])(lVar15 + 0x40) = pauVar11;
                puVar4 = (undefined8 *)(*pauVar11 + uVar16 * 8);
                FUN_1400d2d90(puVar4,*(undefined8 **)(lVar15 + 0x10),
                              (ulonglong)*(ushort *)(lVar15 + 0x5e) * 2 + 2);
                *(undefined8 **)(lVar15 + 0x10) = puVar4;
                puVar4 = (undefined8 *)((longlong)puVar4 + uVar16 * 2);
                FUN_1400d2d90(puVar4,*(undefined8 **)(lVar15 + 8),
                              (ulonglong)((uint)*(ushort *)(lVar15 + 0x60) * 2));
                *(undefined8 **)(lVar15 + 8) = puVar4;
                puVar4 = (undefined8 *)((longlong)puVar4 + uVar16 * 2);
                FUN_1400d2d90(puVar4,*(undefined8 **)(lVar15 + 0x38),
                              (ulonglong)*(ushort *)(lVar15 + 0x60));
                *(undefined8 **)(lVar15 + 0x38) = puVar4;
                *(short *)(lVar15 + 0x60) = (short)uVar7;
                *(byte *)(lVar15 + 100) = *(byte *)(lVar15 + 100) | 0x10;
              }
              uVar7 = (uint)*(ushort *)(lVar15 + 0x5e);
              lVar18 = *(longlong *)(lVar15 + 8);
              uVar16 = 0;
              do {
                sVar5 = *(short *)(*(longlong *)(lVar13 + 8) + uVar16 * 2);
                if ((ulonglong)*(ushort *)(lVar15 + 0x5e) != 0) {
                  uVar17 = 0;
                  do {
                    if (*(short *)(lVar18 + uVar17 * 2) == sVar5) {
                      lVar19 = 0;
                      do {
                        bVar1 = *(byte *)(*(longlong *)(*(longlong *)(lVar15 + 0x40) + uVar17 * 8) +
                                         lVar19);
                        bVar2 = *(byte *)(*(longlong *)(*(longlong *)(lVar13 + 0x40) + uVar16 * 8) +
                                         lVar19);
                        if (bVar1 == bVar2) {
                          if ((ulonglong)bVar1 == 0) goto LAB_140081823;
                        }
                        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
                        lVar19 = lVar19 + 1;
                      } while( true );
                    }
                    uVar17 = uVar17 + 1;
                  } while (uVar17 != *(ushort *)(lVar15 + 0x5e));
                }
                *(short *)(lVar18 + (longlong)(int)uVar7 * 2) = sVar5;
                *(undefined8 *)(*(longlong *)(lVar15 + 0x40) + (longlong)(int)uVar7 * 8) =
                     *(undefined8 *)(*(longlong *)(lVar13 + 0x40) + uVar16 * 8);
                if (*(char *)(*(longlong *)(lVar13 + 0x38) + uVar16) != '\0') {
                  *(byte *)(lVar15 + 0x65) = *(byte *)(lVar15 + 0x65) | 2;
                }
                uVar7 = uVar7 + 1;
LAB_140081823:
                uVar16 = uVar16 + 1;
              } while (uVar16 != uVar22);
              goto LAB_14008166a;
            }
          }
          *(undefined2 *)(lVar15 + 0x60) = *(undefined2 *)(lVar15 + 0x5e);
        }
LAB_14008166a:
        lVar15 = *(longlong *)(lVar15 + 0x28);
      } while (lVar15 != 0);
    }
    uVar16 = (ulonglong)*(short *)(param_2 + 0x36);
    if ((longlong)uVar16 < 1) {
      iVar6 = 0;
    }
    else {
      iVar6 = 0;
      uVar17 = 0;
      do {
        psVar21 = *(short **)(lVar13 + 8);
        uVar23 = uVar22;
        do {
          if ((int)uVar23 < 1) {
            iVar6 = iVar6 + (uint)((*(byte *)(*(longlong *)(param_2 + 8) + 0x12 + uVar17 * 0x18) &
                                   0x20) == 0);
            break;
          }
          uVar23 = (ulonglong)((int)uVar23 - 1);
          sVar5 = *psVar21;
          psVar21 = psVar21 + 1;
        } while (uVar17 != (longlong)sVar5);
        uVar17 = uVar17 + 1;
      } while (uVar17 != uVar16);
    }
    local_48._0_4_ = (uint)uVar20;
    local_48._0_4_ = iVar6 + (uint)local_48;
    uVar7 = (uint)*(ushort *)(lVar13 + 0x60);
    if ((int)(uint)*(ushort *)(lVar13 + 0x60) < (int)(uint)local_48) {
      uVar16 = (ulonglong)(int)((uint)local_48 * 0xd);
      if (uVar12 == 0) {
        pauVar11 = (undefined1 (*) [16])FUN_140002c10(uVar16);
      }
      else {
        pauVar11 = (undefined1 (*) [16])FUN_14001cfd0(uVar12,uVar16);
      }
      if (pauVar11 == (undefined1 (*) [16])0x0) {
        return;
      }
      FUN_1400d1de0(pauVar11,0,uVar16);
      uVar12 = (ulonglong)(uint)local_48;
      FUN_1400d2d90((undefined8 *)pauVar11,*(undefined8 **)(lVar13 + 0x40),
                    (ulonglong)*(ushort *)(lVar13 + 0x60) << 3);
      *(undefined1 (**) [16])(lVar13 + 0x40) = pauVar11;
      puVar4 = (undefined8 *)(*pauVar11 + uVar12 * 8);
      FUN_1400d2d90(puVar4,*(undefined8 **)(lVar13 + 0x10),
                    (ulonglong)*(ushort *)(lVar13 + 0x5e) * 2 + 2);
      *(undefined8 **)(lVar13 + 0x10) = puVar4;
      puVar4 = (undefined8 *)((longlong)puVar4 + uVar12 * 2);
      FUN_1400d2d90(puVar4,*(undefined8 **)(lVar13 + 8),
                    (ulonglong)((uint)*(ushort *)(lVar13 + 0x60) * 2));
      *(undefined8 **)(lVar13 + 8) = puVar4;
      puVar4 = (undefined8 *)((longlong)puVar4 + uVar12 * 2);
      FUN_1400d2d90(puVar4,*(undefined8 **)(lVar13 + 0x38),(ulonglong)*(ushort *)(lVar13 + 0x60));
      *(undefined8 **)(lVar13 + 0x38) = puVar4;
      *(short *)(lVar13 + 0x60) = (short)(uint)local_48;
      *(byte *)(lVar13 + 100) = *(byte *)(lVar13 + 100) | 0x10;
      uVar16 = (ulonglong)*(ushort *)(param_2 + 0x36);
      uVar7 = (uint)local_48;
    }
    if (0 < (short)uVar16) {
      psVar21 = *(short **)(lVar13 + 8);
      lVar15 = 0;
      local_48 = uVar22;
      do {
        psVar24 = psVar21;
        uVar12 = local_48;
        do {
          if ((int)uVar12 < 1) {
            if ((*(byte *)(*(longlong *)(param_2 + 8) + 0x12 + lVar15 * 0x18) & 0x20) == 0) {
              iVar6 = (int)local_48;
              psVar21[iVar6] = (short)lVar15;
              *(char **)(*(longlong *)(lVar13 + 0x40) + (longlong)iVar6 * 8) = "BINARY";
              local_48 = (ulonglong)(iVar6 + 1);
              uVar16 = (ulonglong)*(ushort *)(param_2 + 0x36);
            }
            break;
          }
          uVar12 = (ulonglong)((int)uVar12 - 1);
          sVar5 = *psVar24;
          psVar24 = psVar24 + 1;
        } while (lVar15 != sVar5);
        lVar15 = lVar15 + 1;
      } while (lVar15 < (short)uVar16);
      uVar7 = (uint)*(ushort *)(lVar13 + 0x60);
    }
    if ((short)uVar7 == 0) {
      uVar12 = 0xffffffffffffffff;
    }
    else {
      uVar22 = (ulonglong)(uVar7 & 0xffff) + 1;
      uVar12 = 0;
      do {
        uVar20 = *(ushort *)(*(longlong *)(lVar13 + 8) + -4 + uVar22 * 2);
        uVar16 = (ulonglong)(short)uVar20;
        if (((-1 < (longlong)uVar16) && (uVar20 < 0x3f)) &&
           ((*(ushort *)(*(longlong *)(*(longlong *)(lVar13 + 0x18) + 8) + 0x12 + uVar16 * 0x18) &
            0x20) == 0)) {
          uVar12 = uVar12 | 1L << (uVar16 & 0x3f);
        }
        uVar22 = uVar22 - 1;
      } while (1 < uVar22);
      uVar12 = ~uVar12;
    }
    *(ulonglong *)(lVar13 + 0x68) = uVar12;
  }
  else {
    puVar4 = *(undefined8 **)
              (*(longlong *)(param_2 + 8) + (longlong)*(short *)(param_2 + 0x34) * 0x18);
    if (puVar4 == (undefined8 *)0x0) {
      uVar7 = 0;
    }
    else {
      uVar7 = FUN_1400d1d60((longlong)puVar4);
      uVar7 = uVar7 & 0x3fffffff;
    }
    pcVar9 = (char *)FUN_14001cfd0(uVar12,(ulonglong)(uVar7 + 0x49));
    if (pcVar9 != (char *)0x0) {
      pcVar9[0] = '\0';
      pcVar9[1] = '\0';
      pcVar9[2] = '\0';
      pcVar9[3] = '\0';
      pcVar9[4] = '\0';
      pcVar9[5] = '\0';
      pcVar9[6] = '\0';
      pcVar9[7] = '\0';
      pcVar9[8] = '\0';
      pcVar9[9] = '\0';
      pcVar9[10] = '\0';
      pcVar9[0xb] = '\0';
      pcVar9[0xc] = '\0';
      pcVar9[0xd] = '\0';
      pcVar9[0xe] = '\0';
      pcVar9[0xf] = '\0';
      pcVar9[0x30] = '\0';
      pcVar9[0x31] = '\0';
      pcVar9[0x32] = '\0';
      pcVar9[0x33] = '\0';
      pcVar9[0x34] = '\0';
      pcVar9[0x35] = '\0';
      pcVar9[0x36] = '\0';
      pcVar9[0x37] = '\0';
      pcVar9[0x38] = '\0';
      pcVar9[0x39] = '\0';
      pcVar9[0x3a] = '\0';
      pcVar9[0x3b] = '\0';
      pcVar9[0x3c] = '\0';
      pcVar9[0x3d] = '\0';
      pcVar9[0x3e] = '\0';
      pcVar9[0x3f] = '\0';
      pcVar9[0x20] = '\0';
      pcVar9[0x21] = '\0';
      pcVar9[0x22] = '\0';
      pcVar9[0x23] = '\0';
      pcVar9[0x24] = '\0';
      pcVar9[0x25] = '\0';
      pcVar9[0x26] = '\0';
      pcVar9[0x27] = '\0';
      pcVar9[0x28] = '\0';
      pcVar9[0x29] = '\0';
      pcVar9[0x2a] = '\0';
      pcVar9[0x2b] = '\0';
      pcVar9[0x2c] = '\0';
      pcVar9[0x2d] = '\0';
      pcVar9[0x2e] = '\0';
      pcVar9[0x2f] = '\0';
      pcVar9[0x10] = '\0';
      pcVar9[0x11] = '\0';
      pcVar9[0x12] = '\0';
      pcVar9[0x13] = '\0';
      pcVar9[0x14] = '\0';
      pcVar9[0x15] = '\0';
      pcVar9[0x16] = '\0';
      pcVar9[0x17] = '\0';
      pcVar9[0x18] = '\0';
      pcVar9[0x19] = '\0';
      pcVar9[0x1a] = '\0';
      pcVar9[0x1b] = '\0';
      pcVar9[0x1c] = '\0';
      pcVar9[0x1d] = '\0';
      pcVar9[0x1e] = '\0';
      pcVar9[0x1f] = '\0';
      pcVar9[0x40] = '\0';
      pcVar9[0x41] = '\0';
      pcVar9[0x42] = '\0';
      pcVar9[0x43] = '\0';
      pcVar9[0x44] = '\0';
      pcVar9[0x45] = '\0';
      pcVar9[0x46] = '\0';
      pcVar9[0x47] = '\0';
      *pcVar9 = ';';
      pcVar9[0x32] = -1;
      pcVar9[0x33] = -1;
      *(char **)(pcVar9 + 8) = pcVar9 + 0x48;
      if (uVar7 == 0) {
        uVar22 = 0;
      }
      else {
        uVar22 = (ulonglong)uVar7;
        FUN_1400d2d90((undefined8 *)(pcVar9 + 0x48),puVar4,uVar22);
      }
      pcVar9[uVar22 + 0x48] = '\0';
      pcVar9[0x28] = '\x01';
      pcVar9[0x29] = '\0';
      pcVar9[0x2a] = '\0';
      pcVar9[0x2b] = '\0';
    }
    puVar10 = (uint *)FUN_1400b0080(*param_1,pcVar9);
    if (puVar10 != (uint *)0x0) {
      if ((1 < *(byte *)((longlong)param_1 + 0x10c)) &&
         (plVar14 = (longlong *)param_1[0x31], plVar14 != (longlong *)0x0)) {
        do {
          if (*plVar14 == param_2 + 0x34) {
            *plVar14 = *(longlong *)(puVar10 + 2);
            break;
          }
          plVar14 = (longlong *)plVar14[3];
        } while (plVar14 != (longlong *)0x0);
      }
      *(undefined1 *)(puVar10 + 6) = *(undefined1 *)((longlong)param_1 + 0x10a);
      *(undefined2 *)(param_2 + 0x34) = 0xffff;
      FUN_14005c9f0(param_1,(undefined8 *)0x0,(undefined8 *)0x0,(int *)0x0,puVar10,
                    (uint)*(byte *)(param_2 + 0x3e),0,(char *)0x0,0,0,2);
      if ((*(char *)(uVar12 + 99) == '\0') && ((int)param_1[6] == 0)) {
        for (lVar13 = *(longlong *)(param_2 + 0x10); lVar13 != 0;
            lVar13 = *(longlong *)(lVar13 + 0x28)) {
          if ((*(uint *)(lVar13 + 100) & 3) == 2) goto LAB_140081542;
        }
        lVar13 = 0;
        goto LAB_140081542;
      }
    }
    *(byte *)(param_2 + 0x30) = *(byte *)(param_2 + 0x30) & 0x7f;
  }
  return;
}

