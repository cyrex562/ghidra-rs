
void FUN_1400b24c0(undefined **param_1,longlong *param_2,undefined8 param_3,int param_4,
                  longlong param_5,int param_6)

{
  int *piVar1;
  byte bVar2;
  byte bVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined1 (*pauVar6) [16];
  short sVar7;
  uint uVar8;
  longlong lVar9;
  double *pdVar10;
  undefined8 uVar11;
  longlong *plVar12;
  longlong lVar13;
  ulonglong uVar14;
  short *psVar15;
  uint *puVar16;
  undefined **ppuVar17;
  undefined *puVar18;
  uint uVar19;
  longlong *plVar20;
  byte *pbVar21;
  longlong lVar22;
  int iVar23;
  ulonglong uVar24;
  byte *pbVar25;
  uint *puVar26;
  short sVar27;
  ushort *puVar28;
  longlong lVar29;
  longlong lVar30;
  longlong lVar31;
  undefined1 (*pauVar32) [16];
  short sVar33;
  short sVar34;
  short sVar35;
  short sVar36;
  short sVar37;
  short sVar38;
  short sVar39;
  short sVar40;
  short sVar41;
  short sVar42;
  short sVar43;
  short sVar44;
  short sVar45;
  short sVar46;
  short sVar47;
  undefined1 local_d4 [4];
  int local_d0;
  int local_cc;
  undefined8 local_c8;
  int local_bc;
  undefined1 (*local_b8) [16];
  longlong local_b0;
  longlong *local_a8;
  undefined *local_a0;
  undefined **local_98;
  char local_89;
  
  local_a0 = *param_1;
  if (((local_a0[0x31] & 0x40) != 0) && (*(char *)((longlong)param_2 + 0x3f) == '\0')) {
    lVar22 = param_2[0xc];
    if (lVar22 == 0) {
      local_bc = -0x8000;
    }
    else {
      plVar20 = (longlong *)(*(longlong *)(local_a0 + 0x20) + 0x18);
      local_bc = -1;
      do {
        local_bc = local_bc + 1;
        lVar9 = *plVar20;
        plVar20 = plVar20 + 4;
      } while (lVar9 != lVar22);
    }
    local_89 = *(char *)((longlong)param_1 + 199);
    plVar20 = (longlong *)param_2[9];
    local_cc = param_4;
    local_c8 = param_3;
    local_a8 = param_2;
    local_98 = param_1;
    if (plVar20 != (longlong *)0x0) {
      lVar9 = (longlong)local_bc;
      lVar22 = *(longlong *)(*(longlong *)(local_a0 + 0x20) + lVar9 * 0x20);
      local_d0 = (int)param_3 + 1;
      do {
        local_b0 = 0;
        local_b8 = (undefined1 (*) [16])0x0;
        if (param_5 != 0) {
          lVar31 = plVar20[2];
          if (*param_2 == 0) {
            if (lVar31 == 0) goto LAB_1400b26f0;
          }
          else if (lVar31 != 0) {
            lVar13 = 0;
            do {
              bVar2 = *(byte *)(*param_2 + lVar13);
              if (bVar2 == *(byte *)(lVar31 + lVar13)) {
                if ((ulonglong)bVar2 == 0) goto LAB_1400b26f0;
              }
              else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[*(byte *)(lVar31 + lVar13)])
              break;
              lVar13 = lVar13 + 1;
            } while( true );
          }
          if (0 < (longlong)(int)plVar20[5]) {
            lVar31 = 0;
            do {
              iVar23 = *(int *)((longlong)plVar20 + lVar31 + 0x40);
              if ((-1 < *(int *)(param_5 + (longlong)iVar23 * 4)) ||
                 ((param_6 != 0 && (iVar23 == *(short *)((longlong)param_2 + 0x34)))))
              goto LAB_1400b26f0;
              lVar31 = lVar31 + 0x10;
            } while ((longlong)(int)plVar20[5] * 0x10 != lVar31);
          }
          goto LAB_1400b262b;
        }
LAB_1400b26f0:
        if (*(char *)((longlong)param_1 + 199) == '\0') {
          pdVar10 = (double *)FUN_140011020((longlong *)param_1,0,(byte *)plVar20[2],lVar22);
        }
        else {
          pdVar10 = (double *)FUN_14001a970((longlong)local_a0,(byte *)plVar20[2],lVar22);
        }
        if (pdVar10 == (double *)0x0) {
LAB_1400b2747:
          if (local_89 == '\0') {
            return;
          }
          if (local_a0[99] != '\0') {
            return;
          }
          if (pdVar10 == (double *)0x0) {
            plVar12 = (longlong *)param_1[2];
            if (plVar12 == (longlong *)0x0) {
              if ((param_1[0x14] == (undefined *)0x0) && (((*param_1)[0x5c] & 8) == 0)) {
                *(undefined1 *)((longlong)param_1 + 0x23) = 1;
              }
              plVar12 = FUN_1400119b0((longlong *)param_1);
            }
            iVar23 = (int)plVar12[0x13];
            if (0 < (int)plVar20[5]) {
              iVar23 = iVar23 + (int)plVar20[5] + 1;
              lVar31 = 0;
              do {
                uVar8 = *(uint *)(plVar20 + lVar31 * 2 + 8);
                sVar7 = (short)uVar8;
                sVar27 = sVar7;
                if ((-1 < sVar7) && (lVar13 = *plVar20, (*(uint *)(lVar13 + 0x30) & 0x20) != 0)) {
                  uVar19 = uVar8 & 0x7fff;
                  lVar30 = *(longlong *)(lVar13 + 8);
                  if (sVar7 == 0) {
                    sVar27 = 0;
                  }
                  else {
                    if (uVar19 < 4) {
                      uVar14 = 0;
                      sVar27 = 0;
                    }
                    else {
                      if (uVar19 < 0x10) {
                        sVar27 = 0;
                        uVar24 = 0;
                      }
                      else {
                        uVar14 = (ulonglong)(uVar8 & 0x7ff0);
                        sVar27 = 0;
                        sVar33 = 0;
                        sVar34 = 0;
                        sVar35 = 0;
                        sVar36 = 0;
                        sVar37 = 0;
                        sVar38 = 0;
                        sVar39 = 0;
                        lVar29 = 0;
                        sVar40 = 0;
                        sVar41 = 0;
                        sVar42 = 0;
                        sVar43 = 0;
                        sVar44 = 0;
                        sVar45 = 0;
                        sVar46 = 0;
                        sVar47 = 0;
                        do {
                          sVar40 = sVar40 + ((*(ushort *)(lVar30 + 0x12 + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar41 = sVar41 + ((*(ushort *)(lVar30 + 0x2a + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar42 = sVar42 + ((*(ushort *)(lVar30 + 0x42 + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar43 = sVar43 + ((*(ushort *)(lVar30 + 0x5a + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar44 = sVar44 + ((*(ushort *)(lVar30 + 0x72 + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar45 = sVar45 + ((*(ushort *)(lVar30 + 0x8a + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar46 = sVar46 + ((*(ushort *)(lVar30 + 0xa2 + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar47 = sVar47 + ((*(ushort *)(lVar30 + 0xba + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar27 = sVar27 + ((*(ushort *)(lVar30 + 0xd2 + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar33 = sVar33 + ((*(ushort *)(lVar30 + 0xea + lVar29) ^ 0xffff) >> 5 & 1
                                            );
                          sVar34 = sVar34 + ((*(ushort *)(lVar30 + 0x102 + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          sVar35 = sVar35 + ((*(ushort *)(lVar30 + 0x11a + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          sVar36 = sVar36 + ((*(ushort *)(lVar30 + 0x132 + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          sVar37 = sVar37 + ((*(ushort *)(lVar30 + 0x14a + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          sVar38 = sVar38 + ((*(ushort *)(lVar30 + 0x162 + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          sVar39 = sVar39 + ((*(ushort *)(lVar30 + 0x17a + lVar29) ^ 0xffff) >> 5 &
                                            1);
                          lVar29 = lVar29 + 0x180;
                        } while ((ulonglong)(uVar19 * 8 & 0xffffff80) * 3 != lVar29);
                        sVar27 = sVar39 + sVar47 + sVar35 + sVar43 +
                                 sVar37 + sVar45 + sVar33 + sVar41 +
                                 sVar38 + sVar46 + sVar34 + sVar42 +
                                 sVar36 + sVar44 + sVar27 + sVar40;
                        if ((uVar8 & 0x7ff0) == uVar19) goto LAB_1400b2aa9;
                        uVar24 = uVar14;
                        if ((uVar8 & 0xc) == 0) goto LAB_1400b2a78;
                      }
                      uVar14 = (ulonglong)(uVar8 & 0x7ffc);
                      sVar33 = 0;
                      sVar34 = 0;
                      sVar35 = 0;
                      puVar28 = (ushort *)(lVar30 + uVar24 * 0x18 + 0x5a);
                      lVar29 = uVar24 - uVar14;
                      do {
                        sVar27 = sVar27 + ((puVar28[-0x24] ^ 0xffff) >> 5 & 1);
                        sVar33 = sVar33 + ((puVar28[-0x18] ^ 0xffff) >> 5 & 1);
                        sVar34 = sVar34 + ((puVar28[-0xc] ^ 0xffff) >> 5 & 1);
                        sVar35 = sVar35 + ((*puVar28 ^ 0xffff) >> 5 & 1);
                        puVar28 = puVar28 + 0x30;
                        lVar29 = lVar29 + 4;
                      } while (lVar29 != 0);
                      sVar27 = sVar35 + sVar33 + sVar34 + sVar27;
                      if ((uVar8 & 0x7ffc) == uVar19) goto LAB_1400b2aa9;
                    }
LAB_1400b2a78:
                    lVar29 = uVar19 - uVar14;
                    pbVar25 = (byte *)(lVar30 + uVar14 * 0x18 + 0x12);
                    do {
                      sVar27 = sVar27 + (ushort)((*pbVar25 & 0x20) == 0);
                      pbVar25 = pbVar25 + 0x18;
                      lVar29 = lVar29 + -1;
                    } while (lVar29 != 0);
                  }
LAB_1400b2aa9:
                  if ((*(byte *)(lVar30 + 0x12 + (ulonglong)uVar19 * 0x18) & 0x20) != 0) {
                    sVar27 = (sVar7 - sVar27) + *(short *)(lVar13 + 0x38);
                  }
                }
                iVar4 = (int)plVar12[0x13];
                lVar13 = (longlong)iVar4;
                if (iVar4 < *(int *)((longlong)plVar12 + 0x9c)) {
                  *(int *)(plVar12 + 0x13) = iVar4 + 1;
                  lVar30 = plVar12[0x12];
                  *(undefined4 *)(lVar30 + lVar13 * 0x18) = 0x32;
                  *(int *)(lVar30 + 4 + lVar13 * 0x18) = sVar27 + local_d0;
                  *(int *)(lVar30 + 8 + lVar13 * 0x18) = iVar23;
                  *(undefined4 *)(lVar30 + 0xc + lVar13 * 0x18) = 0;
                  *(undefined8 *)(lVar30 + 0x10 + lVar13 * 0x18) = 0;
                }
                else {
                  FUN_1400535b0((longlong)plVar12,0x32,sVar27 + local_d0,iVar23,0);
                }
                lVar31 = lVar31 + 1;
              } while (lVar31 < (int)plVar20[5]);
              iVar23 = (int)plVar12[0x13];
              param_1 = local_98;
            }
            bVar2 = *(byte *)((longlong)plVar20 + 0x2c);
            if (iVar23 < *(int *)((longlong)plVar12 + 0x9c)) {
              *(int *)(plVar12 + 0x13) = iVar23 + 1;
              lVar31 = plVar12[0x12];
              lVar13 = (longlong)iVar23;
              *(undefined4 *)(lVar31 + lVar13 * 0x18) = 0x9c;
              *(uint *)(lVar31 + 4 + lVar13 * 0x18) = (uint)bVar2;
              *(undefined8 *)(lVar31 + 8 + lVar13 * 0x18) = 0xffffffff;
              *(undefined8 *)(lVar31 + 0x10 + lVar13 * 0x18) = 0;
            }
            else {
              FUN_1400535b0((longlong)plVar12,0x9c,(uint)bVar2,0xffffffff,0);
            }
          }
        }
        else {
          uVar11 = FUN_1400b4340((longlong *)param_1,(longlong)pdVar10,(longlong)plVar20,&local_b0,
                                 &local_b8);
          lVar31 = local_b0;
          pauVar6 = local_b8;
          if ((int)uVar11 != 0) goto LAB_1400b2747;
          if (local_b8 == (undefined1 (*) [16])0x0) {
            local_d4 = (undefined1  [4])*(undefined4 *)(plVar20 + 8);
            pauVar32 = (undefined1 (*) [16])local_d4;
            if (0 < (int)plVar20[5]) goto LAB_1400b2b1e;
LAB_1400b2c07:
            uVar8 = 0;
          }
          else {
            pauVar32 = local_b8;
            if ((int)plVar20[5] < 1) goto LAB_1400b2c07;
LAB_1400b2b1e:
            uVar8 = 0;
            lVar13 = 0;
            lVar30 = 0;
            puVar18 = local_a0;
            do {
              if (*(int *)((longlong)*pauVar32 + lVar13 * 2) ==
                  (int)*(short *)((longlong)local_a8 + 0x34)) {
                *(undefined4 *)((longlong)*pauVar32 + lVar13 * 2) = 0xffffffff;
              }
              if (*(longlong *)(puVar18 + 0x1f8) != 0) {
                psVar15 = (short *)((longlong)pdVar10 + 0x34);
                if (lVar31 != 0) {
                  psVar15 = (short *)(*(longlong *)(lVar31 + 8) + lVar13);
                }
                uVar14 = FUN_1400861f0((longlong *)local_98,*pdVar10,
                                       *(longlong **)
                                        ((longlong)pdVar10[1] + (longlong)*psVar15 * 0x18),local_bc)
                ;
                uVar8 = (uint)((int)uVar14 == 2);
                puVar18 = local_a0;
              }
              lVar30 = lVar30 + 1;
              lVar13 = lVar13 + 2;
            } while (lVar30 < (int)plVar20[5]);
          }
          ppuVar17 = local_98;
          iVar23 = local_bc;
          if ((local_bc != 1) &&
             (*(char *)(*(longlong *)(*(longlong *)(*local_98 + 0x20) + 8 + lVar9 * 0x20) + 0x11) !=
              '\0')) {
            FUN_1400745f0((longlong *)local_98,local_bc,*(int *)(pdVar10 + 5),'\0',*pdVar10);
          }
          param_2 = local_a8;
          iVar4 = local_cc;
          piVar1 = (int *)((longlong)ppuVar17 + 0x34);
          *piVar1 = *piVar1 + 1;
          if ((int)local_c8 != 0) {
            FUN_1400b5050((ulonglong *)ppuVar17,iVar23,pdVar10,local_b0,plVar20,(uint *)pauVar32,
                          (int)local_c8,-1,uVar8);
          }
          if (iVar4 != 0) {
            ppuVar17 = (undefined **)local_98[0x14];
            if ((undefined **)local_98[0x14] == (undefined **)0x0) {
              ppuVar17 = local_98;
            }
            if (((longlong *)ppuVar17[0x2e] == (longlong *)0x0) ||
               (((lVar31 = *(longlong *)ppuVar17[0x2e], lVar31 != plVar20[6] ||
                 (*(char *)((longlong)plVar20 + 0x2d) != '\b')) &&
                ((lVar31 != plVar20[7] || (*(char *)((longlong)plVar20 + 0x2e) != '\b')))))) {
              FUN_1400b5050((ulonglong *)local_98,iVar23,pdVar10,local_b0,plVar20,(uint *)pauVar32,
                            iVar4,1,uVar8);
            }
          }
          param_1 = local_98;
          if (pauVar6 != (undefined1 (*) [16])0x0) {
            if (*(longlong *)(local_a0 + 0x300) == 0) {
              if (pauVar6 < *(undefined1 (**) [16])(local_a0 + 0x1f0)) {
                if (pauVar6 < *(undefined1 (**) [16])(local_a0 + 0x1e0)) {
                  if (pauVar6 < *(undefined1 (**) [16])(local_a0 + 0x1e8)) goto LAB_1400b2d4c;
                  *(undefined8 *)*pauVar6 = *(undefined8 *)(local_a0 + 0x1c8);
                  *(undefined1 (**) [16])(local_a0 + 0x1c8) = pauVar6;
                }
                else {
                  *(undefined8 *)*pauVar6 = *(undefined8 *)(local_a0 + 0x1d8);
                  *(undefined1 (**) [16])(local_a0 + 0x1d8) = pauVar6;
                }
              }
              else {
LAB_1400b2d4c:
                if (DAT_14011ca28 != 0) {
                  iVar23 = (*DAT_14011ca60)(pauVar6);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar23;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(pauVar6);
              }
            }
            else {
              FUN_14001cf80((longlong)local_a0,(ulonglong)pauVar6);
            }
          }
        }
LAB_1400b262b:
        plVar20 = (longlong *)plVar20[1];
      } while (plVar20 != (longlong *)0x0);
      lVar22 = param_2[0xc];
    }
    puVar26 = (uint *)(lVar22 + 0x50);
    pbVar25 = (byte *)*param_2;
    if (*(longlong *)(lVar22 + 0x60) == 0) {
      puVar16 = (uint *)(lVar22 + 0x54);
    }
    else {
      bVar2 = *pbVar25;
      if (bVar2 == 0) {
        uVar8 = 0;
      }
      else {
        uVar8 = 0;
        pbVar21 = pbVar25;
        do {
          pbVar21 = pbVar21 + 1;
          uVar8 = ((byte)(&DAT_1400fd2b0)[bVar2] + uVar8) * -0x61c8864f;
          bVar2 = *pbVar21;
        } while (bVar2 != 0);
      }
      puVar26 = (uint *)(*(longlong *)(lVar22 + 0x60) +
                        ((ulonglong)uVar8 % (ulonglong)*puVar26) * 0x10);
      puVar16 = puVar26;
    }
    uVar8 = *puVar16;
    puVar16 = (uint *)&DAT_14011eb38;
    if (uVar8 != 0) {
      puVar26 = puVar26 + 2;
LAB_1400b2e35:
      puVar26 = *(uint **)puVar26;
      uVar8 = uVar8 - 1;
      lVar22 = 0;
      do {
        bVar2 = *(byte *)(*(longlong *)(puVar26 + 6) + lVar22);
        if (bVar2 == pbVar25[lVar22]) {
          if ((ulonglong)bVar2 == 0) {
            puVar16 = puVar26;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[pbVar25[lVar22]]) goto LAB_1400b2e75;
        lVar22 = lVar22 + 1;
      } while( true );
    }
LAB_1400b2e7e:
    plVar20 = *(longlong **)(puVar16 + 4);
    if (plVar20 != (longlong *)0x0) {
      do {
        ppuVar17 = local_98;
        local_b0 = 0;
        local_b8 = (undefined1 (*) [16])0x0;
        if (param_5 == 0) {
LAB_1400b2fd0:
          if ((((*(char *)((longlong)plVar20 + 0x2c) != '\0') || ((local_a0[0x32] & 8) != 0)) ||
              (local_98[0x14] != (undefined *)0x0)) || (*(char *)(local_98 + 4) != '\0')) {
            uVar11 = FUN_1400b4340((longlong *)local_98,(longlong)local_a8,(longlong)plVar20,
                                   &local_b0,&local_b8);
            if ((int)uVar11 == 0) {
              puVar26 = (uint *)FUN_14001cfd0((longlong)*ppuVar17,0x78);
              if (puVar26 != (uint *)0x0) {
                puVar26[0] = 1;
                puVar26[1] = 1;
                *(undefined1 (*) [16])(puVar26 + 2) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 6) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 10) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 0xe) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 0x12) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 0x16) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 0x1a) = (undefined1  [16])0x0;
                *(undefined1 (*) [16])(puVar26 + 4) = (undefined1  [16])0x0;
                puVar5 = (undefined8 *)*plVar20;
                *(undefined8 **)(puVar26 + 10) = puVar5;
                *(undefined8 *)(puVar26 + 6) = *puVar5;
                *(int *)((longlong)puVar5 + 0x2c) = *(int *)((longlong)puVar5 + 0x2c) + 1;
                uVar8 = *(uint *)((longlong)local_98 + 0x34);
                *(uint *)((longlong)local_98 + 0x34) = uVar8 + 1;
                puVar26[0x13] = uVar8;
                if (local_cc != 0) {
                  FUN_1400b6ab0(local_98,puVar26,(longlong)local_a8,local_b0,plVar20,local_b8,
                                local_cc,-1);
                }
                if ((int)local_c8 != 0) {
                  bVar2 = *(byte *)((longlong)plVar20 + (ulonglong)(param_5 != 0) + 0x2d);
                  FUN_1400b6ab0(local_98,puVar26,(longlong)local_a8,local_b0,plVar20,local_b8,
                                (int)local_c8,1);
                  if ((*(char *)((longlong)plVar20 + 0x2c) == '\0') && ((bVar2 & 0xfd) != 8)) {
                    ppuVar17 = (undefined **)local_98[0x14];
                    if ((undefined **)local_98[0x14] == (undefined **)0x0) {
                      ppuVar17 = local_98;
                    }
                    *(undefined1 *)((longlong)ppuVar17 + 0x21) = 1;
                  }
                }
                puVar26[6] = 0;
                puVar26[7] = 0;
                FUN_1400504b0((longlong)local_a0,(int *)puVar26);
              }
              pauVar6 = local_b8;
              if (local_b8 != (undefined1 (*) [16])0x0) {
                if (local_a0 == (undefined *)0x0) {
LAB_1400b31ac:
                  if (DAT_14011ca28 != 0) {
                    iVar23 = (*DAT_14011ca60)(local_b8);
                    DAT_14011e7a0 = DAT_14011e7a0 - iVar23;
                    DAT_14011e7e8 = DAT_14011e7e8 + -1;
                  }
                  (*DAT_14011ca50)(pauVar6);
                }
                else if (*(longlong *)(local_a0 + 0x300) == 0) {
                  if (*(undefined1 (**) [16])(local_a0 + 0x1f0) <= local_b8) goto LAB_1400b31ac;
                  if (local_b8 < *(undefined1 (**) [16])(local_a0 + 0x1e0)) {
                    if (local_b8 < *(undefined1 (**) [16])(local_a0 + 0x1e8)) goto LAB_1400b31ac;
                    *(undefined8 *)*local_b8 = *(undefined8 *)(local_a0 + 0x1c8);
                    *(undefined1 (**) [16])(local_a0 + 0x1c8) = local_b8;
                  }
                  else {
                    *(undefined8 *)*local_b8 = *(undefined8 *)(local_a0 + 0x1d8);
                    *(undefined1 (**) [16])(local_a0 + 0x1d8) = local_b8;
                  }
                }
                else {
                  FUN_14001cf80((longlong)local_a0,(ulonglong)local_b8);
                }
              }
            }
            else {
              if (local_89 == '\0') {
                return;
              }
              if (local_a0[99] != '\0') {
                return;
              }
            }
          }
        }
        else if (0 < (longlong)(int)plVar20[5]) {
          lVar22 = 0;
          do {
            if (0 < *(short *)((longlong)local_a8 + 0x36)) {
              lVar9 = 0;
              do {
                if ((-1 < *(int *)(param_5 + lVar9 * 4)) ||
                   ((param_6 != 0 && (lVar9 == *(short *)((longlong)local_a8 + 0x34))))) {
                  plVar12 = (longlong *)(lVar9 * 0x18 + local_a8[1]);
                  if (plVar20[lVar22 * 2 + 9] != 0) {
                    lVar31 = 0;
                    do {
                      bVar2 = *(byte *)(*plVar12 + lVar31);
                      bVar3 = *(byte *)(plVar20[lVar22 * 2 + 9] + lVar31);
                      if (bVar2 == bVar3) {
                        if ((ulonglong)bVar2 == 0) goto LAB_1400b2fd0;
                      }
                      else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[bVar3])
                      goto LAB_1400b2f2b;
                      lVar31 = lVar31 + 1;
                    } while( true );
                  }
                  if ((*(byte *)((longlong)plVar12 + 0x12) & 1) != 0) goto LAB_1400b2fd0;
                }
LAB_1400b2f2b:
                lVar9 = lVar9 + 1;
              } while (lVar9 != *(short *)((longlong)local_a8 + 0x36));
            }
            lVar22 = lVar22 + 1;
          } while (lVar22 != (int)plVar20[5]);
        }
        plVar20 = (longlong *)plVar20[3];
      } while (plVar20 != (longlong *)0x0);
    }
  }
  return;
LAB_1400b2e75:
  if (uVar8 == 0) goto LAB_1400b2e7e;
  goto LAB_1400b2e35;
}

