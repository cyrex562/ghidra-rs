
void FUN_140064240(undefined **param_1,uint *param_2,uint *param_3,uint *param_4,uint param_5,
                  longlong param_6)

{
  ushort *puVar1;
  byte bVar2;
  int iVar3;
  ulonglong *puVar4;
  undefined *puVar5;
  undefined4 uVar6;
  undefined1 (*pauVar7) [16];
  longlong *plVar8;
  bool bVar9;
  short sVar10;
  int iVar11;
  uint uVar12;
  undefined4 uVar13;
  uint *puVar14;
  undefined8 uVar15;
  undefined1 (*pauVar16) [16];
  byte *pbVar17;
  undefined7 extraout_var;
  longlong lVar18;
  undefined7 extraout_var_00;
  longlong *plVar19;
  ushort uVar20;
  ushort uVar21;
  uint uVar22;
  int iVar23;
  longlong *plVar24;
  undefined1 *puVar25;
  ulonglong uVar26;
  int *piVar27;
  undefined *puVar28;
  ulonglong uVar29;
  longlong *plVar30;
  longlong lVar31;
  char *pcVar32;
  ulonglong uVar33;
  uint uVar34;
  uint *puVar35;
  undefined **ppuVar36;
  char cVar37;
  uint uVar38;
  longlong lVar39;
  int iVar40;
  ulonglong uVar41;
  undefined **local_228;
  uint *local_220;
  longlong local_218;
  undefined8 local_210;
  undefined8 uStack_208;
  undefined8 local_200;
  undefined8 uStack_1f8;
  longlong local_1f0;
  ulonglong local_1e8;
  ulonglong local_1e0;
  undefined *local_1d8;
  undefined **local_1d0;
  undefined8 local_1c8;
  code *pcStack_1c0;
  undefined8 local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined1 (*local_1a0) [16];
  ulonglong local_198;
  ulonglong local_190;
  int local_184;
  uint local_180;
  int local_17c;
  undefined *local_178;
  undefined8 local_170;
  ulonglong local_168;
  longlong *local_160;
  ulonglong local_158;
  ulonglong local_150;
  uint local_144;
  byte *local_140;
  ulonglong local_138;
  uint *local_130;
  ulonglong local_128;
  int local_120;
  undefined4 local_11c;
  uint *local_118;
  uint *local_110;
  uint *local_108;
  int *local_100;
  ulonglong local_f8;
  uint *local_f0;
  ulonglong local_e8;
  ulonglong local_e0;
  int local_d4;
  longlong local_d0;
  uint local_c4;
  longlong local_c0;
  undefined1 (*local_b8) [16];
  longlong *local_b0;
  int local_a4;
  int local_a0;
  uint local_9c;
  uint *local_98;
  ulonglong local_90;
  undefined1 (*local_88) [16];
  longlong *local_80;
  ulonglong local_78;
  uint local_6c;
  longlong *local_68;
  char local_59;
  
  local_120 = 0;
  puVar28 = *param_1;
  if ((*(int *)(param_1 + 6) != 0) || (puVar28[99] != '\0')) goto LAB_140064281;
  if (*(longlong *)(param_2 + 2) == 0) {
    puVar14 = param_2 + 4;
  }
  else {
    plVar24 = (longlong *)(*(longlong *)(puVar28 + 0x20) + 0x18);
    lVar31 = -0x100000000;
    do {
      lVar31 = lVar31 + 0x100000000;
      lVar39 = *plVar24;
      plVar24 = plVar24 + 4;
    } while (lVar39 != *(longlong *)(param_2 + 2));
    puVar14 = (uint *)(*(longlong *)(puVar28 + 0x20) + (lVar31 >> 0x1b));
  }
  local_98 = param_2;
  local_68 = (longlong *)
             FUN_140011020((longlong *)param_1,0,*(byte **)(param_2 + 6),*(longlong *)puVar14);
  puVar4 = *(ulonglong **)(local_98 + 10);
  if (puVar4 != (ulonglong *)0x0) {
    puVar5 = *param_1;
    if ((puVar5 == (undefined *)0x0) || (*(longlong *)(puVar5 + 0x300) == 0)) {
      piVar27 = (int *)((longlong)puVar4 + 0x2c);
      *piVar27 = *piVar27 + -1;
      if (*piVar27 != 0) goto LAB_140064367;
    }
    FUN_140054e50((longlong)puVar5,puVar4);
  }
LAB_140064367:
  *(longlong **)(local_98 + 10) = local_68;
  param_2 = local_98;
  if (local_68 == (longlong *)0x0) goto LAB_140064281;
  *(int *)((longlong)local_68 + 0x2c) = *(int *)((longlong)local_68 + 0x2c) + 1;
  if ((local_98[0x12] & 2) != 0) {
    plVar24 = (longlong *)local_68[2];
    if (plVar24 != (longlong *)0x0) {
LAB_140064392:
      lVar31 = 0;
      do {
        bVar2 = *(byte *)(*plVar24 + lVar31);
        if (bVar2 == *(byte *)(*(longlong *)(local_98 + 0x1a) + lVar31)) {
          if ((ulonglong)bVar2 == 0) {
            *(longlong **)(local_98 + 0x1c) = plVar24;
            goto LAB_1400643fc;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar2] !=
                 (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(local_98 + 0x1a) + lVar31)])
        goto LAB_1400643c5;
        lVar31 = lVar31 + 1;
      } while( true );
    }
LAB_1400643ce:
    FUN_1400117e0((longlong *)param_1);
    *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
    param_2 = local_98;
    goto LAB_140064281;
  }
LAB_1400643fc:
  if (local_68[0xc] == 0) {
    uVar41 = 0xffff8000;
  }
  else {
    plVar24 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    uVar41 = 0xffffffff;
    do {
      uVar41 = (ulonglong)((int)uVar41 + 1);
      lVar31 = *plVar24;
      plVar24 = plVar24 + 4;
    } while (lVar31 != local_68[0xc]);
  }
  local_b0 = (longlong *)FUN_1400b0210((longlong *)param_1,local_68,0x80,(int *)param_3,&local_144);
  plVar24 = local_68;
  local_78 = 0;
  if (1 < (int)*local_98) {
    local_78 = (ulonglong)*param_3;
  }
  local_59 = *(char *)((longlong)local_68 + 0x3f);
  iVar11 = FUN_140088650((ulonglong *)param_1,local_68);
  param_2 = local_98;
  if (iVar11 != 0) goto LAB_140064281;
  uVar15 = FUN_1400b0950((longlong *)param_1,(longlong)plVar24,local_144);
  param_2 = local_98;
  if ((int)uVar15 != 0) goto LAB_140064281;
  uVar12 = *(uint *)((longlong)param_1 + 0x34);
  local_198 = (ulonglong)uVar12;
  uVar34 = uVar12 + 1;
  *(uint *)((longlong)param_1 + 0x34) = uVar34;
  lVar31 = local_68[2];
  local_6c = uVar12;
  if ((*(byte *)(local_68 + 6) & 0x80) == 0) {
    local_c0 = 0;
LAB_14006450c:
    if (lVar31 == 0) goto LAB_140064540;
    uVar26 = 0;
    do {
      if (local_c0 == lVar31) {
        local_6c = uVar34 + (int)uVar26;
      }
      uVar22 = (int)uVar26 + 1;
      uVar26 = (ulonglong)uVar22;
      lVar31 = *(longlong *)(lVar31 + 0x28);
    } while (lVar31 != 0);
    *(uint *)((longlong)param_1 + 0x34) = uVar34 + uVar22;
  }
  else {
    if (lVar31 != 0) {
      local_c0 = lVar31;
      do {
        if ((*(uint *)(local_c0 + 100) & 3) == 2) goto LAB_14006450c;
        local_c0 = *(longlong *)(local_c0 + 0x28);
      } while (local_c0 != 0);
      local_c0 = 0;
      goto LAB_14006450c;
    }
    local_c0 = 0;
LAB_140064540:
    uVar26 = 0;
  }
  if (param_6 != 0) {
    local_6c = *(uint *)(param_6 + 0x4c);
    uVar34 = *(uint *)(param_6 + 0x50);
    *(uint *)((longlong)param_1 + 0x34) = uVar12;
  }
  local_1e0 = (ulonglong)uVar34;
  local_1f0 = param_6;
  local_98[0x13] = local_6c;
  local_1e8 = uVar26;
  pauVar16 = (undefined1 (*) [16])
             FUN_14001cfd0((longlong)puVar28,
                           uVar26 + (longlong)
                                    ((int)uVar26 + 1 + (int)*(short *)((longlong)local_68 + 0x36)) *
                                    4 + 2);
  plVar24 = local_68;
  param_2 = local_98;
  if (pauVar16 == (undefined1 (*) [16])0x0) goto LAB_140064281;
  piVar27 = (int *)(*pauVar16 + (longlong)*(short *)((longlong)local_68 + 0x36) * 4);
  local_b8 = (undefined1 (*) [16])(piVar27 + uVar26 + 1);
  uVar29 = (ulonglong)((int)local_1e8 + 1);
  uVar15 = CONCAT71((int7)((ulonglong)local_98 >> 8),1);
  local_178 = puVar28;
  local_118 = param_4;
  local_100 = piVar27;
  local_f0 = param_3;
  FUN_1400d1de0(local_b8,(uint)uVar15,uVar29);
  *(undefined1 *)((longlong)piVar27 + uVar29 + 4 + uVar26 * 4) = 0;
  local_128 = uVar29;
  if (0 < (longlong)*(short *)((longlong)plVar24 + 0x36)) {
    FUN_1400d1de0(pauVar16,(uint)CONCAT71((int7)((ulonglong)uVar15 >> 8),0xff),
                  (longlong)*(short *)((longlong)plVar24 + 0x36) << 2);
  }
  param_2 = local_98;
  uStack_1f8 = 0;
  local_210 = 0;
  uStack_208 = 0;
  local_220 = local_98;
  local_218 = param_6;
  local_200 = 0x200;
  local_228 = param_1;
  local_80 = (longlong *)FUN_140073ba0((longlong *)param_1);
  local_88 = pauVar16;
  if (local_80 != (longlong *)0x0) {
    if ((int)*local_f0 < 1) {
      local_11c = 0xffffffff;
      local_170 = 0;
      puVar14 = (uint *)0x0;
      local_140 = (byte *)0x0;
    }
    else {
      local_130 = local_f0 + 2;
      local_11c = 0xffffffff;
      uVar26 = 0;
      local_d0 = (longlong)(int)(uint)uVar41 << 5;
      local_140 = (byte *)0x0;
      puVar14 = (uint *)0x0;
      local_170 = 0;
      do {
        pbVar17 = *(byte **)(local_130 + uVar26 * 8 + 2);
        if ((pbVar17 == (byte *)0x0) || (bVar2 = *pbVar17, bVar2 == 0)) {
          cVar37 = '\0';
        }
        else {
          cVar37 = '\0';
          do {
            pbVar17 = pbVar17 + 1;
            cVar37 = cVar37 + (&DAT_1400fd2b0)[bVar2];
            bVar2 = *pbVar17;
          } while (bVar2 != 0);
        }
        puVar35 = local_130 + uVar26 * 8;
        local_108 = puVar14;
        if ((int)local_78 == 0) {
          bVar9 = FUN_140082ca0(&local_228,*(longlong *)puVar35);
          param_2 = local_98;
          if ((int)CONCAT71(extraout_var,bVar9) != 0) goto LAB_140066489;
        }
        local_90 = uVar26;
        if (0 < (longlong)*(short *)((longlong)local_68 + 0x36)) {
          local_110 = (uint *)local_68[1];
          uVar29 = 0;
          do {
            if (*(char *)((longlong)local_110 + uVar29 * 0x18 + 0xe) == cVar37) {
              puVar14 = local_110 + uVar29 * 6;
              lVar31 = 0;
              do {
                bVar2 = *(byte *)(*(longlong *)puVar14 + lVar31);
                if (bVar2 == *(byte *)(*(longlong *)(puVar35 + 2) + lVar31)) {
                  if ((ulonglong)bVar2 == 0) {
                    if (uVar29 == (longlong)*(short *)((longlong)local_68 + 0x34)) {
                      local_140 = *(byte **)puVar35;
                      puVar14 = (uint *)CONCAT71((int7)((ulonglong)puVar14 >> 8),1);
                      local_11c = (int)uVar26;
                    }
                    else {
                      puVar1 = (ushort *)((longlong)puVar14 + 0x12);
                      puVar14 = local_108;
                      if ((local_c0 == 0) || ((*puVar1 & 1) == 0)) {
                        if ((*puVar1 & 0x60) != 0) {
                          FUN_1400117e0((longlong *)param_1);
                          param_2 = local_98;
                          goto LAB_140066489;
                        }
                      }
                      else {
                        local_170 = 1;
                      }
                    }
                    *(int *)(*local_88 + uVar29 * 4) = (int)uVar26;
                    uVar29 = uVar29 & 0xffffffff;
                    pcVar32 = *(char **)(local_110 + uVar29 * 6);
                    goto LAB_1400648ee;
                  }
                }
                else if ((&DAT_1400fd2b0)[bVar2] !=
                         (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(puVar35 + 2) + lVar31)]) break;
                lVar31 = lVar31 + 1;
              } while( true );
            }
            uVar29 = uVar29 + 1;
          } while (uVar29 != (longlong)*(short *)((longlong)local_68 + 0x36));
        }
        if ((local_c0 != 0) ||
           (uVar15 = FUN_14001b360(*(longlong *)(puVar35 + 2)), (int)uVar15 == 0)) {
          FUN_1400117e0((longlong *)param_1);
          *(undefined1 *)((longlong)param_1 + 0x1d) = 1;
          param_2 = local_98;
          goto LAB_140066489;
        }
        local_140 = *(byte **)puVar35;
        puVar14 = (uint *)CONCAT71((int7)((ulonglong)puVar14 >> 8),1);
        uVar29 = 0xffffffffffffffff;
        local_11c = (undefined4)local_90;
        pcVar32 = "ROWID";
        param_2 = local_98;
LAB_1400648ee:
        pauVar16 = local_88;
        puVar28 = *param_1;
        if (((*(code **)(puVar28 + 0x1f8) != (code *)0x0) && (puVar28[0xc5] == '\0')) &&
           (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
          uVar13 = 0x17;
          uVar12 = (**(code **)(puVar28 + 0x1f8))
                             (*(undefined8 *)(puVar28 + 0x200),0x17,*local_68,pcVar32,
                              *(undefined8 *)(*(longlong *)(local_178 + 0x20) + local_d0),
                              param_1[0x2a]);
          param_4 = local_118;
          if (uVar12 != 1) {
            if ((uVar12 & 0xfffffffd) == 0) {
              param_2 = local_98;
              if (uVar12 == 2) {
                *(undefined4 *)(*pauVar16 + uVar29 * 4) = 0xffffffff;
              }
              goto LAB_1400646cf;
            }
            uVar13 = 1;
          }
          FUN_1400117e0((longlong *)param_1);
          *(undefined4 *)(param_1 + 3) = uVar13;
          param_2 = local_98;
          goto LAB_14006649c;
        }
LAB_1400646cf:
        uVar26 = local_90 + 1;
      } while ((longlong)uVar26 < (longlong)(int)*local_f0);
    }
    local_130 = (uint *)CONCAT44(local_130._4_4_,(int)local_170 + (int)puVar14);
    plVar24 = local_68;
    local_108 = puVar14;
    if ((*(byte *)(local_68 + 6) & 0x60) != 0) {
      uVar26 = (ulonglong)*(ushort *)((longlong)local_68 + 0x36);
      do {
        if ((short)uVar26 < 1) break;
        bVar9 = false;
        lVar31 = 0x12;
        lVar39 = 0;
        do {
          if ((*(int *)(*pauVar16 + lVar39 * 4) < 0) &&
             ((*(byte *)(plVar24[1] + lVar31) & 0x60) != 0)) {
            uVar21 = *(ushort *)(plVar24[1] + -2 + lVar31);
            if ((uVar21 == 0) || (*(char *)((longlong)plVar24 + 0x3f) != '\0')) {
LAB_140064a55:
              uVar21 = 0;
            }
            else {
              piVar27 = (int *)plVar24[10];
              if ((piVar27 == (int *)0x0) || (*piVar27 < (int)(uint)uVar21)) goto LAB_140064a55;
              local_1c8 = 0;
              local_1b8 = 0;
              uStack_1b0 = 0;
              local_1a8 = 0;
              pcStack_1c0 = FUN_1400bdca0;
              local_1a0 = pauVar16;
              if (*(longlong *)(piVar27 + (ulonglong)uVar21 * 8 + -6) == 0) goto LAB_140064a55;
              FUN_14007c080((longlong)&local_1c8,*(longlong *)(piVar27 + (ulonglong)uVar21 * 8 + -6)
                           );
              param_2 = local_98;
              puVar14 = local_108;
              plVar24 = local_68;
              uVar21 = local_1a8._4_2_;
            }
            uVar20 = uVar21 & 0xfffd;
            if ((char)puVar14 != '\0') {
              uVar20 = uVar21;
            }
            if (uVar20 != 0) {
              *(undefined4 *)(*pauVar16 + lVar39 * 4) = 99999;
              bVar9 = true;
            }
          }
          lVar39 = lVar39 + 1;
          uVar26 = (ulonglong)*(short *)((longlong)plVar24 + 0x36);
          lVar31 = lVar31 + 0x18;
        } while (lVar39 < (longlong)uVar26);
      } while (bVar9);
    }
    puVar14 = local_130;
    *(ulonglong *)(param_2 + 0x18) = -(ulonglong)(*(char *)((longlong)plVar24 + 0x3f) == '\x01');
    local_180 = (uint)local_130 & 0xff;
    uVar12 = FUN_1400b0550((longlong *)param_1,plVar24,(longlong)pauVar16,local_180);
    uVar26 = (ulonglong)(param_5 == 5);
    lVar31 = local_68[2];
    if (lVar31 == 0) {
      uVar29 = 0;
    }
    else {
      local_90 = CONCAT44(local_90._4_4_,(uint)(param_5 == 5));
      local_d0 = CONCAT44(local_d0._4_4_,uVar12);
      local_110 = (uint *)CONCAT71(local_110._1_7_,1 < uVar12 || (char)puVar14 != '\0');
      uVar29 = 0;
      piVar27 = local_100;
      puVar14 = local_108;
      lVar39 = local_c0;
      do {
        if (lVar31 == lVar39 || (char)local_110 != '\0') {
LAB_140064be8:
          iVar11 = *(int *)(param_1 + 7);
          *(uint *)(param_1 + 7) = (uint)*(ushort *)(lVar31 + 0x60) + iVar11 + 1;
joined_r0x000140064c02:
          iVar11 = iVar11 + 1;
          if (iVar11 == 0) goto LAB_140064b6b;
        }
        else {
          if (*(longlong *)(lVar31 + 0x48) != 0) {
            local_1c8 = 0;
            local_1b8 = 0;
            uStack_1b0 = 0;
            local_1a8 = 0;
            pcStack_1c0 = FUN_1400bdca0;
            local_1a0 = pauVar16;
            FUN_14007c080((longlong)&local_1c8,*(longlong *)(lVar31 + 0x48));
            uVar21 = (ushort)((ulonglong)local_1a8 >> 0x20);
            uVar20 = uVar21 & 0xfffd;
            if ((char)local_108 != '\0') {
              uVar20 = uVar21;
            }
            puVar14 = local_108;
            if (uVar20 != 0) goto LAB_140064be8;
          }
          if (*(short *)(lVar31 + 0x5e) != 0) {
            lVar39 = 4;
            uVar26 = 0;
            do {
              lVar18 = (longlong)*(short *)(*(longlong *)(lVar31 + 8) + uVar26 * 2);
              if (lVar18 < 0) {
                lVar18 = *(longlong *)(*(longlong *)(lVar31 + 0x50) + lVar39 * 2);
                local_1c8 = 0;
                local_1b8 = 0;
                uStack_1b0 = 0;
                local_1a8 = 0;
                pcStack_1c0 = FUN_1400bdca0;
                if (lVar18 == 0) {
                  local_1a8._4_2_ = 0;
                  local_1a0 = pauVar16;
                }
                else {
                  local_1a0 = pauVar16;
                  FUN_14007c080((longlong)&local_1c8,lVar18);
                  puVar14 = local_108;
                }
                uVar21 = local_1a8._4_2_ & 0xfffd;
                if ((char)puVar14 != '\0') {
                  uVar21 = local_1a8._4_2_;
                }
                if (uVar21 != 0) goto LAB_140064ca5;
              }
              else if (-1 < *(int *)(*pauVar16 + lVar18 * 4)) {
LAB_140064ca5:
                iVar11 = *(int *)(param_1 + 7);
                *(uint *)(param_1 + 7) = iVar11 + (uint)*(ushort *)(lVar31 + 0x60) + 1;
                piVar27 = local_100;
                lVar39 = local_c0;
                if (param_5 == 0xb) {
                  uVar13 = (uint)local_90;
                  if (*(char *)(lVar31 + 0x62) == '\x05') {
                    uVar13 = 1;
                  }
                  local_90 = CONCAT44(local_90._4_4_,uVar13);
                }
                goto joined_r0x000140064c02;
              }
              uVar26 = uVar26 + 1;
              lVar39 = lVar39 + 0x10;
            } while (uVar26 < *(ushort *)(lVar31 + 0x5e));
            piVar27 = local_100;
            lVar39 = local_c0;
          }
LAB_140064b6b:
          (*local_b8)[uVar29 + 1] = 0;
          iVar11 = 0;
        }
        piVar27[uVar29] = iVar11;
        uVar29 = uVar29 + 1;
        lVar31 = *(longlong *)(lVar31 + 0x28);
      } while (lVar31 != 0);
      uVar29 = uVar29 & 0xffffffff;
      uVar26 = local_90 & 0xffffffff;
      uVar12 = (uint)local_d0;
    }
    plVar24 = local_b0;
    local_120 = (int)uVar26;
    iVar11 = *(int *)(param_1 + 7);
    *(int *)(param_1 + 7) = iVar11 + 1;
    local_100[uVar29] = iVar11 + 1;
    if (local_120 != 0) {
      FUN_1400d1de0(local_b8,(uint)CONCAT71((int7)(uVar26 >> 8),1),local_128);
    }
    if (*(char *)((longlong)param_1 + 0x1e) == '\0') {
      *(byte *)(local_80 + 0x1a) = *(byte *)(local_80 + 0x1a) | 0x10;
    }
    FUN_140080d00((longlong *)param_1,uVar12 != 0 || plVar24 != (longlong *)0x0,(uint)uVar41);
    puVar14 = local_110;
    cVar37 = *(char *)((longlong)local_68 + 0x3f);
    iVar11 = 0;
    iVar23 = 0;
    local_184 = 0;
    uVar26 = (ulonglong)local_110 >> 0x20;
    local_110 = (uint *)(uVar26 << 0x20);
    local_a0 = 0;
    if (cVar37 != '\x01') {
      iVar11 = *(int *)(param_1 + 7) + 1;
      if ((plVar24 == (longlong *)0x0) && ((char)local_170 == '\0')) {
        local_110 = (uint *)(uVar26 << 0x20);
        iVar23 = iVar11;
        if (uVar12 != 0) goto LAB_140064dce;
      }
      else {
LAB_140064dce:
        iVar23 = *(short *)((longlong)local_68 + 0x36) + iVar11;
        local_110 = (uint *)CONCAT44(SUB84(puVar14,4),*(int *)(param_1 + 7) + 2);
      }
      local_a0 = local_100[uVar29];
      iVar40 = iVar23;
      if (((char)local_130 != '\0' || plVar24 != (longlong *)0x0) || uVar12 != 0) {
        iVar40 = iVar23 + 1;
      }
      iVar23 = iVar23 + 1;
      if (((char)local_130 == '\0' && plVar24 == (longlong *)0x0) && uVar12 == 0) {
        iVar23 = iVar11;
      }
      local_184 = iVar40 + 1;
      *(int *)(param_1 + 7) = *(short *)((longlong)local_68 + 0x36) + iVar40;
    }
    local_128 = CONCAT44(local_128._4_4_,iVar23);
    local_90 = CONCAT44(local_90._4_4_,iVar11);
    iVar11 = (int)local_78;
    if (local_59 == '\x02') {
      puVar28 = param_1[0x2a];
      param_1[0x2a] = (undefined *)*local_68;
      ppuVar36 = param_1;
      if (iVar11 == 0) {
        FUN_1400b0a30(param_1,local_68,(char *)local_118,local_6c);
        goto LAB_140064eca;
      }
      uVar41 = 0;
LAB_140064ef8:
      if (cVar37 == '\x01') {
        FUN_1400b8610(param_1,local_98,(longlong)local_68,(longlong)local_f0,local_140,
                      (longlong)local_88,local_118,param_5);
        goto LAB_140066475;
      }
      local_c4 = *(int *)((longlong)param_1 + 0x44) - 1;
      *(uint *)((longlong)param_1 + 0x44) = local_c4;
      local_17c = 0;
      if (((((local_178[0x34] & 1) != 0) && (param_1[0x15] == (undefined *)0x0)) &&
          (*(char *)((longlong)param_1 + 0x1e) == '\0')) &&
         ((param_6 == 0 && (*(char *)((longlong)param_1 + 0xc5) == '\0')))) {
        local_17c = *(int *)(param_1 + 7) + 1;
        *(int *)(param_1 + 7) = local_17c;
        FUN_1400534d0((longlong)local_80,0x46,0,local_17c);
        iVar11 = (int)local_78;
      }
      plVar30 = local_80;
      iVar23 = local_a0;
      lVar31 = local_c0;
      local_1d8 = puVar28;
      local_1d0 = ppuVar36;
      if (((char)uVar41 == '\0') || ((*(byte *)(local_68 + 6) & 0x80) != 0)) {
        if (local_c0 == 0) {
          local_168 = 0;
        }
        else {
          local_168 = (ulonglong)*(ushort *)(local_c0 + 0x5e);
        }
        uVar34 = *(int *)(param_1 + 7) + 1;
        uVar26 = (ulonglong)uVar34;
        local_9c = (uint)(short)local_168;
        iVar23 = *(int *)(param_1 + 7) + local_9c;
        local_a4 = iVar11 + iVar23 + 1;
        *(int *)(param_1 + 7) = local_a4;
        if (param_6 == 0) {
          iVar40 = 0;
          if (local_59 == '\x02') {
            iVar40 = (int)*(short *)((longlong)local_68 + 0x36);
          }
          iVar40 = local_9c + iVar11 + iVar40;
          uVar22 = *(uint *)((longlong)param_1 + 0x34);
          uVar33 = (ulonglong)uVar22;
          *(uint *)((longlong)param_1 + 0x34) = uVar22 + 1;
          local_f8 = uVar41;
          local_e8 = uVar26;
          if (local_c0 == 0) {
            local_138 = uVar29;
            local_d4 = FUN_1400534d0((longlong)local_80,0x73,uVar22,iVar40);
          }
          else {
            local_d0 = CONCAT44(local_d0._4_4_,uVar12);
            local_138 = uVar29;
            FUN_140053550((longlong)local_80,0x49,0,uVar34,iVar23);
            local_e0 = uVar33;
            local_d4 = FUN_1400534d0((longlong)plVar30,0x73,uVar22,iVar40);
            plVar19 = (longlong *)FUN_140074710((ulonglong *)param_1,lVar31);
            if (plVar19 != (longlong *)0x0) {
              *(short *)(plVar19 + 1) = (short)iVar40;
              FUN_140074990(plVar30,plVar19,0xfffffff7);
            }
            uVar33 = local_e0;
            uVar12 = (uint)local_d0;
          }
          uVar26 = local_e8;
          uVar41 = local_f8;
          if ((char)local_f8 == '\0') {
            FUN_1400b9700(param_1,(uint)uVar33,local_c0,(int *)local_f0,(int *)local_98,
                          (char *)local_118);
            if (local_59 == '\x02') {
              local_6c = (uint)uVar33;
            }
          }
          iVar11 = (int)local_78;
          iVar23 = local_d4;
          goto LAB_14006525a;
        }
        local_e0 = 0;
        iVar23 = 0;
        uVar13 = (uint)local_90;
        if (iVar11 == 0) goto LAB_1400652f0;
LAB_14006527c:
        ppuVar36 = (undefined **)param_1[0x14];
        if ((undefined **)param_1[0x14] == (undefined **)0x0) {
          ppuVar36 = param_1;
        }
        *(undefined1 *)(ppuVar36 + 4) = 1;
        local_190 = 1;
        local_78 = 0;
        local_a0 = 1;
        local_150 = 1;
        local_158 = 1;
        local_a4 = (int)uVar26;
        local_160 = (longlong *)0x0;
        plVar30 = local_80;
LAB_140065710:
        pauVar16 = local_88;
        local_e8 = local_e8 & 0xffffffff00000000;
        if (param_6 == 0) {
          if (((int)local_78 != 2 & (byte)uVar41) == 1) {
            FUN_140096800(local_160);
          }
          plVar8 = local_80;
          pauVar7 = local_88;
          plVar19 = local_b0;
          iVar11 = (int)local_78;
          local_f8 = uVar41;
          if (local_59 == '\x02') {
LAB_1400658ca:
            if (iVar11 == 0) {
              uVar13 = (undefined4)local_e0;
              if ((local_c0 == 0 & ((byte)local_a0 ^ 1)) == 0) {
                iVar11 = *(int *)((longlong)param_1 + 0x44) + -1;
                local_b8 = (undefined1 (*) [16])CONCAT44(local_b8._4_4_,iVar11);
                *(int *)((longlong)param_1 + 0x44) = iVar11;
                FUN_1400534d0((longlong)plVar30,0x26,uVar13,local_c4);
                plVar24 = local_80;
                iVar11 = local_a4;
                local_e8 = CONCAT44(local_e8._4_4_,(int)plVar30[0x13]);
                uVar13 = (undefined4)local_e0;
                plVar30 = plVar24;
                if ((char)local_a0 == '\0') {
                  FUN_1400534d0((longlong)local_80,0x84,uVar13,local_a4);
                  iVar23 = 0;
LAB_140065b52:
                  FUN_140011af0(plVar24,0x1e,local_6c,(uint)local_b8,iVar11,iVar23);
                }
                else {
                  if (local_59 == '\x02') {
                    plVar24 = local_b0;
                    pauVar16 = local_88;
                    goto LAB_140065b82;
                  }
                  if (local_c0 != 0) {
                    iVar23 = (int)(short)local_168;
                    iVar11 = (int)uVar26;
                    if (0 < (short)local_168) {
                      iVar40 = 0;
                      do {
                        FUN_140053550((longlong)plVar24,0x5c,uVar13,iVar40,iVar11 + iVar40);
                        iVar40 = iVar40 + 1;
                      } while (iVar23 != iVar40);
                    }
                    goto LAB_140065b52;
                  }
                  uVar6 = (uint)local_90;
                  FUN_1400534d0((longlong)local_80,0x85,uVar13,(uint)local_90);
                  FUN_140053550((longlong)plVar24,0x21,local_6c,(uint)local_b8,uVar6);
                }
                plVar24 = local_b0;
                pauVar16 = local_88;
              }
              else {
                FUN_1400534d0((longlong)plVar30,0x26,uVar13,local_c4);
                iVar11 = *(int *)((longlong)param_1 + 0x44) + -1;
                *(int *)((longlong)param_1 + 0x44) = iVar11;
                uVar6 = (uint)local_90;
                uVar13 = FUN_1400534d0((longlong)plVar30,0x85,uVar13,(uint)local_90);
                local_e8 = CONCAT44(local_e8._4_4_,uVar13);
                local_b8 = (undefined1 (*) [16])CONCAT44(local_b8._4_4_,iVar11);
                FUN_140053550((longlong)plVar30,0x21,local_6c,iVar11,uVar6);
              }
LAB_140065b82:
              uVar41 = local_f8;
              goto LAB_140065b89;
            }
          }
          else {
            iVar23 = (int)local_198;
            if (iVar11 == 0) {
LAB_140065890:
              FUN_1400b0c70((ulonglong *)param_1,local_68,0x65,0,iVar23,(char *)local_b8,(int *)0x0,
                            (int *)0x0);
              iVar11 = (int)local_78;
              goto LAB_1400658ca;
            }
            local_d0 = CONCAT44(local_d0._4_4_,uVar12);
            if (-1 < (int)local_158) {
              (*local_b8)[(int)local_158 - iVar23] = 0;
            }
            uVar34 = (uint)local_150;
            if (-1 < (int)uVar34) {
              (*local_b8)[(int)(uVar34 - iVar23)] = 0;
            }
            plVar24 = local_b0;
            pauVar16 = local_88;
            plVar30 = local_80;
            if ((iVar11 != 2) || ((int)local_1e8 + ((int)~uVar34 >> 0x1f) < 1)) goto LAB_140065890;
            iVar23 = FUN_140073c50((longlong)local_80,0x11);
            FUN_1400b0c70((ulonglong *)param_1,local_68,0x65,0,(int)local_198,(char *)local_b8,
                          (int *)0x0,(int *)0x0);
            iVar11 = (int)local_78;
            plVar24 = plVar19;
            pauVar16 = pauVar7;
            plVar30 = plVar8;
            if (iVar23 != 0) {
              iVar3 = (int)plVar8[0x13];
              iVar40 = iVar3 + -1;
              if (iVar23 == iVar40) {
                *(int *)(local_80 + 0x13) = iVar23;
              }
              else {
                if (*(char *)(*local_80 + 99) == '\0') {
                  if (-1 < iVar23) {
                    iVar40 = iVar23;
                  }
                  puVar25 = (undefined1 *)((longlong)iVar40 * 0x18 + local_80[0x12]);
                }
                else {
                  puVar25 = &DAT_14011eb68;
                }
                *(int *)(puVar25 + 8) = iVar3;
              }
              plVar24 = local_b0;
              pauVar16 = local_88;
              plVar30 = local_80;
              uVar12 = (uint)local_d0;
            }
          }
          if (((uint)local_158 != local_6c) && ((uint)local_150 != local_6c)) {
            FUN_140011af0(plVar30,0x1e,local_6c,local_c4,local_a4,local_9c);
            iVar11 = (int)local_78;
          }
          uVar41 = local_f8;
          uVar34 = local_c4;
          if (iVar11 != 1) {
            uVar34 = *(int *)((longlong)param_1 + 0x44) - 1;
            *(uint *)((longlong)param_1 + 0x44) = uVar34;
          }
          local_b8 = (undefined1 (*) [16])CONCAT44(local_b8._4_4_,uVar34);
          iVar11 = local_a4;
          if (local_c0 == 0) {
            iVar11 = (uint)local_90;
          }
          FUN_1400534d0((longlong)plVar30,0x32,iVar11,local_c4);
        }
        else {
          local_b8 = (undefined1 (*) [16])CONCAT44(local_b8._4_4_,local_c4);
        }
LAB_140065b89:
        if ((char)local_108 != '\0') {
          iVar11 = (uint)local_128;
          if ((char)uVar41 == '\0') {
            FUN_140053550((longlong)plVar30,0x5c,(int)local_e0,local_11c,(uint)local_128);
          }
          else {
            FUN_1400740c0((longlong)param_1,(longlong)local_140,(uint)local_128);
          }
          FUN_140073be0((longlong)plVar30,0xf,iVar11);
        }
        if ((plVar24 == (longlong *)0x0) && ((char)local_170 == '\0')) {
          plVar30 = (longlong *)0x0;
          plVar19 = local_68;
          if (uVar12 != 0) goto LAB_140065c06;
        }
        else {
LAB_140065c06:
          if (uVar12 == 0) {
            uVar34 = 0;
          }
          else {
            uVar34 = FUN_1400b1f20((longlong *)param_1,local_68);
          }
          uVar22 = FUN_1400b1d50((longlong *)param_1,plVar24,(int *)local_f0,0,3,
                                 (undefined *)local_68,param_5);
          plVar19 = local_68;
          if (0 < *(short *)((longlong)local_68 + 0x36)) {
            lVar31 = 0x12;
            uVar41 = 0;
            do {
              uVar21 = *(ushort *)(plVar19[1] + lVar31);
              uVar38 = (uint)uVar41;
              uVar26 = FUN_140077180((longlong)plVar19,uVar38);
              plVar19 = local_68;
              iVar11 = (short)uVar26 + (int)local_110;
              if (((uVar22 | uVar34) == 0xffffffff) ||
                 (((uVar41 < 0x20 && (((uVar22 | uVar34) >> (uVar38 & 0x1f) & 1) != 0)) ||
                  ((uVar21 & 1) != 0)))) {
                FUN_14007ac70(local_80,(longlong)local_68,local_6c,uVar38,iVar11);
              }
              else {
                FUN_1400534d0((longlong)local_80,0x49,0,iVar11);
                plVar19 = local_68;
              }
              uVar41 = uVar41 + 1;
              lVar31 = lVar31 + 0x18;
              pauVar16 = local_88;
            } while ((longlong)uVar41 < (longlong)*(short *)((longlong)plVar19 + 0x36));
          }
          plVar30 = local_b0;
          if (local_c0 == 0 && (char)local_108 == '\0') {
            FUN_1400534d0((longlong)local_80,0x4e,(uint)local_90,(uint)local_128);
            plVar19 = local_68;
          }
        }
        puVar14 = local_f0;
        uVar22 = FUN_1400b1d50((longlong *)param_1,plVar30,(int *)local_f0,1,1,(undefined *)plVar19,
                               param_5);
        uVar34 = local_144;
        local_140 = (byte *)CONCAT44(local_140._4_4_,uVar22);
        uVar41 = (ulonglong)(uint)(int)*(short *)((longlong)local_68 + 0x36);
        plVar24 = local_68;
        if (0 < *(short *)((longlong)local_68 + 0x36)) {
          local_110 = puVar14 + 2;
          local_108 = (uint *)CONCAT44(local_108._4_4_,(int)(short)local_168);
          lVar31 = 0x12;
          uVar26 = 0;
          iVar11 = local_184;
          do {
            if (uVar26 == (longlong)*(short *)((longlong)plVar24 + 0x34)) {
LAB_140065e10:
              FUN_1400534d0((longlong)local_80,0x49,0,iVar11);
LAB_140065e27:
              plVar24 = local_68;
            }
            else if ((*(ushort *)(plVar24[1] + lVar31) & 0x60) == 0) {
              iVar23 = *(int *)(*pauVar16 + uVar26 * 4);
              if (-1 < (longlong)iVar23) {
                if ((char)local_a0 == '\0') {
                  FUN_1400740c0((longlong)param_1,*(longlong *)(local_110 + (longlong)iVar23 * 8),
                                iVar11);
                }
                else {
                  iVar40 = (int)uVar41;
                  if (local_59 != '\x02') {
                    iVar40 = (int)local_108;
                  }
                  FUN_140053550((longlong)local_80,0x5c,(int)local_e0,iVar40 + iVar23,iVar11);
                }
                goto LAB_140065e27;
              }
              if ((uVar26 < 0x20 && (uVar34 & 1) != 0) &&
                 (((uint)local_140 >> ((uint)uVar26 & 0x1f) & 1) == 0)) goto LAB_140065e10;
              FUN_14007ac70(local_80,(longlong)plVar24,local_6c,(uint)uVar26,iVar11);
              local_190 = 0;
              plVar24 = local_68;
            }
            else {
              iVar11 = iVar11 + ((int)((uint)*(ushort *)(plVar24[1] + lVar31) << 0x1a) >> 0x1f);
            }
            uVar26 = uVar26 + 1;
            iVar11 = iVar11 + 1;
            uVar41 = (ulonglong)*(short *)((longlong)plVar24 + 0x36);
            lVar31 = lVar31 + 0x18;
          } while ((longlong)uVar26 < (longlong)uVar41);
        }
        plVar30 = local_80;
        iVar11 = local_184;
        if ((*(byte *)(plVar24 + 6) & 0x60) != 0) {
          FUN_1400b9bf0((longlong *)param_1,local_184,(longlong)plVar24);
          plVar24 = local_68;
        }
        uVar41 = local_1e0;
        uVar34 = (uint)local_b8;
        if ((local_144 & 1) == 0) {
LAB_140066095:
          plVar19 = local_b0;
          if (local_59 != '\x02') {
            iVar11 = (int)uVar41;
            FUN_1400ba320(param_1,local_68,(longlong)local_100,local_6c,iVar11,(uint)local_128,
                          (uint)local_90,(char)local_130,(byte)param_5,uVar34,&local_120,
                          (longlong)local_88,(longlong *)0x0);
            if ((local_120 != 0) || ((char)local_130 != '\0')) {
              if (local_c0 == 0) {
                FUN_140053550((longlong)plVar30,0x21,local_6c,uVar34,(uint)local_90);
              }
              else {
                FUN_140011af0(plVar30,0x1e,local_6c,uVar34,local_a4,local_9c);
              }
            }
            if (uVar12 != 0) {
              FUN_1400b24c0(param_1,local_68,local_90 & 0xffffffff,0,(longlong)local_88,local_180);
            }
            FUN_1400b3210((ulonglong *)param_1,(longlong)local_68,local_6c,iVar11,local_100,-1);
            if ((int)local_190 != 0) {
              FUN_140073be0((longlong)plVar30,0x8d,local_6c);
            }
            if ((1 < uVar12) || ((char)local_130 != '\0')) {
              FUN_1400534d0((longlong)plVar30,0x80,local_6c,0);
            }
            plVar24 = local_68;
            pauVar16 = local_88;
            uVar22 = local_180;
            iVar23 = (uint)local_128;
            if (uVar12 == 0) {
              FUN_1400bd990((longlong)param_1,(longlong)local_68,local_6c,iVar11,(uint)local_128,
                            (longlong)local_100,(uint)((int)local_78 == 2) * 2 + 4,0,0);
            }
            else {
              FUN_1400b24c0(param_1,local_68,0,(uint)local_128,(longlong)local_88,local_180);
              FUN_1400bd990((longlong)param_1,(longlong)plVar24,local_6c,iVar11,iVar23,
                            (longlong)local_100,(uint)((int)local_78 == 2) * 2 + 4,0,0);
              plVar19 = local_b0;
              uVar34 = (uint)local_b8;
              FUN_1400b33e0((longlong *)param_1,plVar24,(longlong)local_f0,(uint)local_90,
                            (longlong)pauVar16,uVar22);
            }
          }
        }
        else {
          FUN_140082060(plVar30,(longlong)plVar24,iVar11);
          plVar19 = local_b0;
          FUN_1400b2250((longlong *)param_1,local_b0,0x80,(int *)local_f0,1,(longlong)plVar24,
                        (uint)local_90,param_5,uVar34);
          if (local_59 != '\x02') {
            local_d0 = CONCAT44(local_d0._4_4_,uVar12);
            if (local_c0 == 0) {
              FUN_140053550((longlong)plVar30,0x21,local_6c,uVar34,(uint)local_90);
            }
            else {
              FUN_140011af0(plVar30,0x1e,local_6c,uVar34,local_a4,local_9c);
            }
            sVar10 = *(short *)((longlong)local_68 + 0x36);
            plVar24 = local_68;
            if (0 < sVar10) {
              lVar31 = 0x12;
              lVar39 = 0;
              iVar23 = iVar11;
              do {
                if ((*(ushort *)(plVar24[1] + lVar31) & 0x60) == 0) {
                  if ((*(int *)(*local_88 + lVar39 * 4) < 0) &&
                     (lVar39 != *(short *)((longlong)plVar24 + 0x34))) {
                    FUN_14007ac70(plVar30,(longlong)plVar24,local_6c,(uint)lVar39,iVar23);
                    sVar10 = *(short *)((longlong)local_68 + 0x36);
                    plVar24 = local_68;
                  }
                }
                else {
                  iVar23 = iVar23 + ((int)((uint)*(ushort *)(plVar24[1] + lVar31) << 0x1a) >> 0x1f);
                }
                lVar39 = lVar39 + 1;
                iVar23 = iVar23 + 1;
                lVar31 = lVar31 + 0x18;
              } while (lVar39 < sVar10);
            }
            uVar12 = (uint)local_d0;
            uVar34 = (uint)local_b8;
            if ((*(byte *)(plVar24 + 6) & 0x60) != 0) {
              FUN_1400b9bf0((longlong *)param_1,iVar11,(longlong)plVar24);
            }
            goto LAB_140066095;
          }
        }
        iVar11 = local_17c;
        if (local_17c != 0) {
          FUN_1400534d0((longlong)plVar30,0x54,local_17c,1);
        }
        FUN_1400b2250((longlong *)param_1,plVar19,0x80,(int *)local_f0,2,(longlong)local_68,
                      (uint)local_90,param_5,uVar34);
        ppuVar36 = local_1d0;
        puVar28 = local_1d8;
        if ((int)local_78 != 1) {
          if ((int)local_78 == 2) {
            FUN_14007a1f0((longlong)plVar30,uVar34);
            FUN_140096800(local_160);
          }
          else {
            FUN_14007a1f0((longlong)plVar30,uVar34);
            FUN_1400534d0((longlong)plVar30,5,(int)local_e0,(int)local_e8);
          }
        }
        FUN_14007a1f0((longlong)plVar30,local_c4);
        if (((*(char *)((longlong)param_1 + 0x1e) == '\0') &&
            (local_1f0 == 0 && param_1[0x15] == (undefined *)0x0)) &&
           (param_1[0x13] != (undefined *)0x0)) {
          FUN_1400b8300((ulonglong *)param_1);
        }
        if (iVar11 != 0) {
          FUN_1400534d0((longlong)plVar30,0x51,iVar11,1);
          FUN_140053ac0(plVar30,1);
          if (*(char *)(*plVar30 + 99) == '\0') {
            FUN_14000d980((longlong *)plVar30[0x14],(undefined8 *)"rows updated",-1,'\x01',
                          (undefined *)0x0);
          }
        }
        goto LAB_140066475;
      }
      uVar26 = 0;
      local_138 = uVar29;
      FUN_140053550((longlong)local_80,0x49,0,local_a0,(uint)local_90);
      uVar34 = *(uint *)((longlong)param_1 + 0x34);
      uVar33 = (ulonglong)uVar34;
      *(uint *)((longlong)param_1 + 0x34) = uVar34 + 1;
      iVar23 = FUN_140053550((longlong)plVar30,0x73,uVar34,0,iVar23);
      iVar11 = (int)local_78;
      local_168 = 0;
      local_a4 = 0;
LAB_14006525a:
      local_e0 = uVar33;
      if (iVar11 != 0) {
        local_9c = (uint)(short)local_168;
        goto LAB_14006527c;
      }
      if (param_6 != 0) {
        uVar29 = local_138;
        uVar13 = (uint)local_90;
LAB_1400652f0:
        puVar14 = (uint *)(ulonglong)local_c4;
        uVar33 = 0x10;
        local_d4 = iVar23;
        FUN_14007a650((ulonglong *)param_1,(byte *)local_118,(ulonglong)puVar14,0x10);
        local_190 = 0;
        local_78 = 1;
        local_150 = 1;
        local_158 = 1;
        local_160 = (longlong *)0x0;
LAB_140065343:
        uVar34 = local_6c;
        plVar30 = local_80;
        lVar31 = local_c0;
        if ((*(byte *)(local_68 + 6) & 0x80) == 0) {
          FUN_1400534d0((longlong)local_80,0x85,local_6c,uVar13);
          plVar30 = local_80;
          if ((int)local_78 == 0) {
            iVar11 = *(int *)(param_1 + 7);
            *(int *)(param_1 + 7) = iVar11 + 1;
            local_100[uVar29] = iVar11 + 1;
            FUN_140053550((longlong)local_80,0x7e,(int)local_e0,local_a0,uVar13);
            local_a0 = 0;
            local_78 = 0;
            local_9c = 0;
          }
          else if (local_d4 == 0) {
            local_a0 = 0;
            local_9c = 0;
          }
          else {
            FUN_14007f080(local_80,local_d4);
            local_a0 = 0;
            local_9c = 0;
          }
        }
        else {
          local_d0 = CONCAT44(local_d0._4_4_,uVar12);
          local_9c = (uint)(short)local_168;
          local_f8 = uVar41;
          local_e8 = uVar26;
          if (0 < (short)local_168) {
            uVar41 = (ulonglong)local_9c;
            local_e8._0_4_ = (int)uVar26;
            iVar11 = (int)local_e8;
            uVar26 = 0;
            do {
              uVar12 = (uint)*(short *)(*(longlong *)(lVar31 + 8) + uVar26 * 2);
              uVar33 = (ulonglong)uVar12;
              puVar14 = (uint *)(ulonglong)uVar34;
              FUN_14007ac70(plVar30,(longlong)local_68,uVar34,uVar12,iVar11 + (int)uVar26);
              uVar26 = uVar26 + 1;
            } while (uVar41 != uVar26);
          }
          if ((int)local_78 == 0) {
            plVar24 = (longlong *)FUN_1400aaca0((longlong)local_178,local_c0,puVar14,uVar33);
            uVar12 = local_9c;
            iVar11 = local_a4;
            uVar26 = local_e8;
            uVar13 = (undefined4)local_e8;
            FUN_140073cc0(plVar30,0x5f,uVar13,local_9c,local_a4,plVar24,local_9c);
            FUN_140011af0(plVar30,0x88,(int)local_e0,iVar11,uVar13,uVar12);
            local_78 = 0;
            local_9c = 0;
            uVar12 = (uint)local_d0;
          }
          else {
            if (local_d4 != 0) {
              FUN_14007f080(plVar30,local_d4);
            }
            local_a4 = (int)local_e8;
            uVar26 = local_e8;
            uVar12 = (uint)local_d0;
          }
          local_a0 = 0;
          plVar24 = local_b0;
          uVar41 = local_f8;
        }
        goto LAB_140065710;
      }
      uVar33 = 0;
      puVar14 = local_118;
      local_d4 = iVar23;
      local_160 = FUN_140091ff0(param_1,local_98,local_118,(int *)0x0,(int *)0x0,
                                (ushort)(local_120 == 0 &&
                                        (((char)local_130 == '\0' &&
                                         (plVar24 == (longlong *)0x0 && uVar12 == 0)) &&
                                        *(char *)((longlong)param_1 + 0x1e) == '\0')) * 8 + 4,
                                (int)local_1e0);
      if (local_160 != (longlong *)0x0) {
        local_158 = local_160[5];
        local_150 = local_158 >> 0x20;
        bVar2 = *(byte *)((longlong)local_160 + 0x42);
        local_190 = (ulonglong)(*(uint *)((longlong)local_160 + 0x44) & 1);
        local_78 = 1;
        if (bVar2 != 1) {
          ppuVar36 = (undefined **)param_1[0x14];
          if ((undefined **)param_1[0x14] == (undefined **)0x0) {
            ppuVar36 = param_1;
          }
          *(undefined1 *)(ppuVar36 + 4) = 1;
          if (bVar2 == 2) {
            local_78 = 2;
            if (-1 < (longlong)local_158) {
              uVar34 = (uint)(local_158 >> 0x20);
              if (local_6c != uVar34) {
                local_78 = (ulonglong)
                           ((uint)((*local_b8)[(int)(uVar34 - (int)local_198)] == '\0') * 2);
              }
            }
          }
          else {
            local_78 = (ulonglong)bVar2;
          }
        }
        plVar24 = local_b0;
        uVar29 = local_138;
        uVar13 = (uint)local_90;
        goto LAB_140065343;
      }
      puVar28 = local_1d8;
      ppuVar36 = local_1d0;
    }
    else {
      puVar28 = (undefined *)0x0;
      ppuVar36 = (undefined **)0x0;
      uVar41 = 0;
      if (iVar11 != 0) goto LAB_140064ef8;
LAB_140064eca:
      bVar9 = FUN_140082ca0(&local_228,(longlong)local_118);
      if ((int)CONCAT71(extraout_var_00,bVar9) == 0) {
        cVar37 = *(char *)((longlong)local_68 + 0x3f);
        uVar41 = CONCAT71((int7)(uVar41 >> 8),1);
        iVar11 = (int)local_78;
        goto LAB_140064ef8;
      }
LAB_140066475:
    }
    param_2 = local_98;
    if (ppuVar36 != (undefined **)0x0) {
      ppuVar36[0x2a] = puVar28;
    }
  }
LAB_140066489:
  param_4 = local_118;
  if (local_178 == (undefined *)0x0) {
LAB_1400664e0:
    pauVar16 = local_88;
    puVar28 = local_178;
    if (DAT_14011ca28 != 0) {
      iVar11 = (*DAT_14011ca60)(local_88);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar11;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pauVar16);
LAB_140066513:
    param_2 = local_98;
  }
  else {
LAB_14006649c:
    puVar28 = local_178;
    if (*(longlong *)(local_178 + 0x300) != 0) {
      FUN_14001cf80((longlong)local_178,(ulonglong)local_88);
      goto LAB_140066513;
    }
    if (*(undefined1 (**) [16])(local_178 + 0x1f0) <= local_88) goto LAB_1400664e0;
    if (local_88 < *(undefined1 (**) [16])(local_178 + 0x1e0)) {
      if (local_88 < *(undefined1 (**) [16])(local_178 + 0x1e8)) goto LAB_1400664e0;
      *(undefined8 *)*local_88 = *(undefined8 *)(local_178 + 0x1c8);
      *(undefined1 (**) [16])(local_178 + 0x1c8) = local_88;
    }
    else {
      *(undefined8 *)*local_88 = *(undefined8 *)(local_178 + 0x1d8);
      *(undefined1 (**) [16])(local_178 + 0x1d8) = local_88;
    }
  }
  param_3 = local_f0;
LAB_140064281:
  FUN_1400504b0((longlong)puVar28,(int *)param_2);
  if (param_3 != (uint *)0x0) {
    FUN_140055d40((longlong)puVar28,(int *)param_3);
  }
  if (param_4 != (uint *)0x0) {
    FUN_14004fd70((longlong)puVar28,(char *)param_4);
  }
  return;
LAB_1400643c5:
  plVar24 = (longlong *)plVar24[5];
  if (plVar24 == (longlong *)0x0) goto LAB_1400643ce;
  goto LAB_140064392;
}

