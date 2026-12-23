
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140020ba0(longlong param_1,char *param_2,longlong param_3,undefined8 *param_4,
                       uint param_5,uint param_6)

{
  char cVar1;
  ulonglong *puVar2;
  int *piVar3;
  longlong lVar4;
  bool bVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  ulonglong in_RAX;
  longlong *plVar10;
  longlong *plVar11;
  longlong lVar12;
  undefined8 *puVar13;
  undefined8 uVar14;
  undefined7 uVar25;
  char *pcVar15;
  char *pcVar16;
  undefined1 (*pauVar17) [16];
  undefined1 *puVar18;
  longlong *plVar19;
  longlong *plVar20;
  byte *pbVar21;
  ulonglong uVar22;
  code *pcVar23;
  code *pcVar24;
  longlong *plVar26;
  undefined8 *puVar27;
  longlong lVar28;
  uint uVar29;
  undefined4 uVar30;
  ulonglong uVar31;
  undefined8 *puVar32;
  undefined1 uVar33;
  int iVar34;
  longlong *plVar35;
  byte bVar36;
  uint uVar37;
  ulonglong uVar38;
  bool bVar39;
  longlong local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined4 local_c8;
  ulonglong local_b8;
  longlong *local_b0;
  uint local_a4;
  uint local_a0;
  uint local_9c;
  char *local_98;
  undefined8 local_90;
  uint local_84;
  char *local_80;
  char *local_78;
  longlong *local_70;
  undefined8 local_68;
  undefined8 *local_60;
  longlong local_58;
  undefined8 *local_50;
  longlong local_48;
  
  local_78 = param_2;
  local_60 = param_4;
  local_48 = param_1;
  if (param_2 == (char *)0x0) {
LAB_140020bfd:
    uVar6 = 2;
    local_84 = (uint)CONCAT71((int7)(in_RAX >> 8),1);
    bVar39 = true;
    if (*(char *)(param_3 + 0x62) != '\x02') {
LAB_140020c0e:
      bVar39 = SUB41(local_84,0);
      local_84 = (param_6 & 0x80) >> 7;
      uVar6 = (param_6 & 0x80) >> 6;
    }
  }
  else {
    cVar1 = *param_2;
    bVar39 = cVar1 == '\0';
    uVar6 = strcmp(param_2,":memory:");
    in_RAX = (ulonglong)uVar6;
    if (uVar6 != 0) {
      if (cVar1 == '\0') goto LAB_140020bfd;
      local_84 = 0;
      goto LAB_140020c0e;
    }
    uVar6 = 2;
    local_84 = 1;
  }
  uVar8 = param_6 & 0xfffffcff | 0x200;
  if ((char)local_84 == '\0' && bVar39 == false) {
    uVar8 = param_6;
  }
  if ((param_6 & 0x100) == 0) {
    uVar8 = param_6;
  }
  plVar10 = (longlong *)FUN_140002c10(0x48);
  if (plVar10 == (longlong *)0x0) {
    return 7;
  }
  plVar10[5] = 0;
  plVar10[6] = 0;
  plVar10[7] = 0;
  plVar10[8] = 0;
  plVar10[3] = 0;
  plVar10[4] = 0;
  plVar10[1] = 0;
  plVar10[2] = 0;
  *plVar10 = param_3;
  plVar10[6] = (longlong)plVar10;
  *(undefined4 *)(plVar10 + 7) = 1;
  if ((bVar39 == false) && ((uVar8 & 0x20000) != 0 && ((uVar8 & 0x40) == 0 & (byte)local_84) == 0))
  {
    local_58 = param_3;
    if (local_78 == (char *)0x0) {
      uVar37 = 1;
    }
    else {
      uVar37 = FUN_1400d1d60((longlong)local_78);
      uVar37 = (uVar37 & 0x3fffffff) + 1;
    }
    uVar29 = *(int *)(local_48 + 8) + 1;
    uVar9 = uVar37;
    if ((int)uVar37 < (int)uVar29) {
      uVar9 = uVar29;
    }
    pcVar16 = (char *)FUN_140002c10((ulonglong)uVar9);
    *(undefined1 *)((longlong)plVar10 + 0x11) = 1;
    if (pcVar16 == (char *)0x0) {
      if (DAT_14011ca28 != 0) {
        iVar7 = (*DAT_14011ca60)(plVar10);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(plVar10);
      return 7;
    }
    if ((byte)local_84 == '\0') {
      *pcVar16 = '\0';
      uVar31 = (**(code **)(local_48 + 0x40))(local_48,local_78,uVar29,pcVar16);
      plVar11 = DAT_14011eb28;
      lVar12 = local_48;
      if ((uVar31 & 0xfffffdff) != 0) {
        FUN_140002d50((longlong)pcVar16);
        FUN_140002d50((longlong)plVar10);
        return uVar31 & 0xffffffff;
      }
    }
    else {
      FUN_1400d2d90((undefined8 *)pcVar16,(undefined8 *)local_78,(ulonglong)uVar37);
      plVar11 = DAT_14011eb28;
      lVar12 = local_48;
    }
joined_r0x000140021005:
    lVar28 = local_48;
    local_48 = lVar12;
    if (plVar11 == (longlong *)0x0) {
      plVar11 = (longlong *)0x0;
    }
    else {
      plVar26 = (longlong *)*plVar11;
      iVar7 = strcmp(pcVar16,(char *)plVar26[0x1a]);
      if ((iVar7 != 0) || (*plVar26 != lVar28)) goto LAB_140021020;
      lVar12 = (longlong)*(int *)(local_58 + 0x28);
      if (0 < lVar12) {
        uVar31 = lVar12 + 1;
        plVar26 = (longlong *)(lVar12 * 0x20 + *(longlong *)(local_58 + 0x20) + -0x18);
        do {
          if ((*plVar26 != 0) && (*(longlong **)(*plVar26 + 8) == plVar11)) {
            FUN_140002d50((longlong)pcVar16);
            FUN_140002d50((longlong)plVar10);
            return 0x13;
          }
          uVar31 = uVar31 - 1;
          plVar26 = plVar26 + -4;
        } while (1 < uVar31);
      }
      plVar10[1] = (longlong)plVar11;
      *(int *)(plVar11 + 0xd) = (int)plVar11[0xd] + 1;
    }
    if (DAT_14011ca28 != 0) {
      iVar7 = (*DAT_14011ca60)(pcVar16);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(pcVar16);
    param_3 = local_58;
    if (plVar11 == (longlong *)0x0) goto LAB_140020cb1;
    puVar13 = local_60;
    lVar12 = local_58;
    if (*(char *)((longlong)plVar10 + 0x11) == '\0') goto LAB_140021bfb;
LAB_1400210ff:
    if (0 < (longlong)*(int *)(lVar12 + 0x28)) {
      lVar28 = 0;
      do {
        plVar26 = *(longlong **)(*(longlong *)(lVar12 + 0x20) + 8 + lVar28);
        if ((plVar26 != (longlong *)0x0) && (*(char *)((longlong)plVar26 + 0x11) != '\0'))
        goto LAB_140021140;
        lVar28 = lVar28 + 0x20;
      } while ((longlong)*(int *)(lVar12 + 0x28) * 0x20 != lVar28);
    }
LAB_140021bfb:
    *puVar13 = plVar10;
    plVar26 = (longlong *)plVar10[1];
    plVar26[1] = *plVar10;
    if (plVar26[9] == 0) {
      lVar12 = *(longlong *)(*plVar26 + 0x118);
      *(undefined4 *)(lVar12 + 0x1c) = 0xfffff830;
      (*DAT_14011caf8)(*(undefined8 *)(lVar12 + 0x40),
                       0x1f4000 / (longlong)(*(int *)(lVar12 + 0x28) + *(int *)(lVar12 + 0x24)) &
                       0xffffffff);
    }
    lVar12 = **(longlong **)(*plVar11 + 0x48);
    if (lVar12 != 0) {
      (**(code **)(lVar12 + 0x50))(*(longlong **)(*plVar11 + 0x48),0x1e,plVar11 + 1);
    }
    return 0;
  }
LAB_140020cb1:
  plVar11 = (longlong *)FUN_140002c10(0x98);
  lVar12 = local_48;
  pcVar16 = local_78;
  if (plVar11 == (longlong *)0x0) {
    uVar31 = 7;
    puVar13 = local_60;
    goto joined_r0x000140020ded;
  }
  local_9c = uVar6 | param_5;
  plVar11[0x10] = 0;
  plVar11[0x11] = 0;
  plVar11[0xe] = 0;
  plVar11[0xf] = 0;
  plVar11[0xc] = 0;
  plVar11[0xd] = 0;
  plVar11[10] = 0;
  plVar11[0xb] = 0;
  plVar11[8] = 0;
  plVar11[9] = 0;
  plVar11[6] = 0;
  plVar11[7] = 0;
  plVar11[4] = 0;
  plVar11[5] = 0;
  plVar11[2] = 0;
  plVar11[3] = 0;
  *plVar11 = 0;
  plVar11[1] = 0;
  plVar11[0x12] = 0;
  local_128 = CONCAT44(local_128._4_4_,0x1000);
  iVar7 = 0x50;
  if (0x50 < *(int *)(local_48 + 4)) {
    iVar7 = *(int *)(local_48 + 4);
  }
  *plVar11 = 0;
  local_a0 = uVar6 | param_5 & 2;
  iVar34 = 1;
  uVar25 = (undefined7)((ulonglong)plVar11 >> 8);
  local_b0 = plVar11;
  local_70 = plVar10;
  if (local_a0 == 0) {
    if (local_78 == (char *)0x0) {
      local_98 = (char *)0x0;
      local_68 = CONCAT71(uVar25,1);
LAB_1400211a8:
      local_90 = 0;
      goto LAB_1400211b0;
    }
    if (*local_78 == '\0') {
      local_68 = 0;
      local_98 = local_78;
      goto LAB_1400211a8;
    }
    iVar34 = *(int *)(local_48 + 8);
    puVar13 = (undefined8 *)FUN_140002c10((longlong)iVar34 * 2 + 2);
    if (puVar13 == (undefined8 *)0x0) goto LAB_14002116f;
    *(undefined1 *)puVar13 = 0;
    local_58 = param_3;
    uVar37 = (**(code **)(lVar12 + 0x40))(lVar12,pcVar16,iVar34 + 1,puVar13);
    uVar6 = (int)(uVar8 << 7) >> 0x1f & 0x60e;
    if (uVar37 != 0x200) {
      uVar6 = uVar37;
    }
    uVar31 = (ulonglong)uVar6;
    uVar37 = FUN_1400d1d60((longlong)puVar13);
    uVar9 = FUN_1400d1d60((longlong)pcVar16);
    uVar9 = uVar9 & 0x3fffffff;
    pcVar15 = pcVar16 + (ulonglong)uVar9 + 1;
    local_80 = pcVar15;
    if (pcVar16[(ulonglong)uVar9 + 1] == '\0') {
      iVar34 = uVar9 + (int)pcVar16;
    }
    else {
      local_50 = puVar13;
      do {
        lVar12 = FUN_1400d1d60((longlong)pcVar15);
        pcVar16 = pcVar15 + lVar12;
        lVar12 = FUN_1400d1d60((longlong)(pcVar15 + lVar12 + 1));
        pcVar15 = pcVar16 + lVar12 + 2;
      } while (pcVar16[lVar12 + 2] != '\0');
      iVar34 = (int)lVar12 + (int)pcVar16 + 1;
      puVar13 = local_50;
    }
    if (uVar6 == 0) {
      uVar37 = uVar37 & 0x3fffffff;
      if ((int)(uVar37 + 8) <= *(int *)(local_48 + 8)) {
        iVar34 = (iVar34 - (int)local_80) + 2;
        local_68 = 0;
        local_90 = 0;
        local_98 = local_78;
        local_50 = puVar13;
        goto LAB_1400211cd;
      }
      uVar31 = 0xe;
      FUN_140005f90(0xe,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300934266133e-314,0xe038
                   );
    }
    if (DAT_14011ca28 != 0) {
      iVar7 = (*DAT_14011ca60)(puVar13);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar13);
LAB_1400214dd:
    plVar10 = local_70;
    puVar13 = local_60;
  }
  else {
    if (local_78 == (char *)0x0) {
      local_90 = 1;
      local_98 = (char *)0x0;
      local_68 = CONCAT71(uVar25,1);
LAB_1400211b0:
      local_50 = (undefined8 *)0x0;
      uVar37 = 0;
      local_80 = (char *)0x0;
      local_58 = param_3;
    }
    else {
      if (*local_78 == '\0') {
        local_90 = CONCAT71(uVar25,1);
        local_68 = 0;
        local_98 = local_78;
        goto LAB_1400211b0;
      }
      lVar12 = FUN_1400d1d60((longlong)local_78);
      puVar13 = (undefined8 *)FUN_140002c10(lVar12 + 1U);
      if (puVar13 == (undefined8 *)0x0) {
LAB_14002116f:
        uVar31 = 7;
        goto LAB_1400214dd;
      }
      local_58 = param_3;
      FUN_1400d2d90(puVar13,(undefined8 *)pcVar16,lVar12 + 1U);
      local_50 = puVar13;
      uVar14 = FUN_1400d1d60((longlong)puVar13);
      uVar37 = (uint)uVar14 & 0x3fffffff;
      uVar25 = (undefined7)((ulonglong)uVar14 >> 8);
      local_68 = CONCAT71(uVar25,1);
      local_98 = (char *)0x0;
      local_90 = CONCAT71(uVar25,1);
      local_80 = (char *)0x0;
      iVar34 = 1;
    }
LAB_1400211cd:
    lVar12 = local_48;
    uVar22 = (ulonglong)(iVar7 + 7U & 0x7ffffff8);
    uVar38 = (ulonglong)uVar37;
    local_b8 = (ulonglong)iVar34;
    uVar31 = ((longlong)*(int *)(local_48 + 4) + 7U & 0xfffffffffffffff8) +
             uVar38 * 3 + uVar22 * 2 + local_b8 + 0x196;
    pauVar17 = (undefined1 (*) [16])FUN_140002c10(uVar31);
    puVar32 = local_50;
    puVar13 = local_60;
    plVar10 = local_70;
    if (pauVar17 == (undefined1 (*) [16])0x0) {
      uVar31 = 7;
      if (local_50 == (undefined8 *)0x0) goto LAB_1400214dd;
      if (DAT_14011ca28 != 0) {
        iVar7 = (*DAT_14011ca60)(local_50);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar32);
    }
    else {
      FUN_1400d1de0(pauVar17,0,uVar31);
      puVar13 = local_50;
      *(undefined1 (**) [16])(pauVar17[0x11] + 8) = pauVar17 + 0x13;
      *(undefined1 **)(pauVar17[4] + 8) = pauVar17[0x17] + 8;
      iVar7 = *(int *)(lVar12 + 4);
      *(undefined1 **)(pauVar17[5] + 8) =
           pauVar17[0x17] + ((longlong)iVar7 + 7U & 0xfffffffffffffff8) + 8;
      puVar18 = pauVar17[0x17] + ((longlong)iVar7 + 7U & 0xfffffffffffffff8) + 8 + uVar22;
      *(undefined1 **)pauVar17[5] = puVar18;
      *(undefined1 (**) [16])(puVar18 + uVar22) = pauVar17;
      puVar32 = (undefined8 *)(puVar18 + uVar22 + 0xc);
      *(undefined8 **)pauVar17[0xd] = puVar32;
      if (uVar38 == 0) {
        *(undefined8 *)(pauVar17[0xd] + 8) = 0;
        *(undefined8 *)(pauVar17[0x12] + 8) = 0;
        lVar12 = local_48;
      }
      else {
        FUN_1400d2d90(puVar32,local_50,uVar38);
        uVar31 = local_b8;
        if (local_80 == (char *)0x0) {
          lVar12 = uVar38 + 2;
        }
        else {
          FUN_1400d2d90((undefined8 *)((longlong)puVar32 + uVar38 + 1),(undefined8 *)local_80,
                        local_b8);
          lVar12 = uVar31 + uVar38 + 1;
        }
        puVar32 = (undefined8 *)((longlong)puVar32 + lVar12);
        *(undefined8 **)(pauVar17[0xd] + 8) = puVar32;
        FUN_1400d2d90(puVar32,puVar13,uVar38);
        *(undefined8 *)((longlong)puVar32 + uVar38) = 0x6c616e72756f6a2d;
        puVar27 = (undefined8 *)((longlong)puVar32 + uVar38 + 9);
        *(undefined8 **)(pauVar17[0x12] + 8) = puVar27;
        FUN_1400d2d90(puVar27,puVar13,uVar38);
        lVar12 = local_48;
        *(undefined4 *)(uVar38 * 2 + 9 + (longlong)puVar32) = 0x6c61772d;
        if (puVar13 != (undefined8 *)0x0) {
          if (DAT_14011ca28 != 0) {
            iVar7 = (*DAT_14011ca60)(puVar13);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar13);
        }
      }
      *(longlong *)*pauVar17 = lVar12;
      *(uint *)(pauVar17[0xb] + 4) = uVar8;
      uVar6 = 0;
      if (((char)local_68 == '\0') && (*local_98 != '\0')) {
        local_a4 = 0;
        uVar8 = (**(code **)(lVar12 + 0x28))
                          (lVar12,*(undefined8 *)pauVar17[0xd],*(undefined8 *)(pauVar17[4] + 8),
                           uVar8 & 0x1087f7f,&local_a4);
        uVar6 = local_a4 >> 7 & 1;
        pauVar17[1][4] = (char)uVar6;
        if (uVar8 == 0) {
          uVar8 = local_a4 & 1;
          bVar36 = (byte)uVar8;
          if (**(longlong **)(pauVar17[4] + 8) == 0) {
            bVar39 = true;
          }
          else {
            uVar31 = (**(code **)(**(longlong **)(pauVar17[4] + 8) + 0x60))();
            bVar39 = (uVar31 & 0x2000) == 0;
          }
          if (uVar8 == 0) {
            uVar30 = 0x200;
            if ((pauVar17[1][0] == '\0') &&
               (uVar31 = (**(code **)(**(longlong **)(pauVar17[4] + 8) + 0x60))(),
               (uVar31 & 0x1000) == 0)) {
              pcVar23 = *(code **)(**(longlong **)(pauVar17[4] + 8) + 0x58);
              if (pcVar23 == (code *)0x0) {
                uVar30 = 0x1000;
              }
              else {
                uVar37 = (*pcVar23)();
                uVar8 = 0x10000;
                if (uVar37 < 0x10000) {
                  uVar8 = uVar37;
                }
                if (0x1f < (int)uVar37) {
                  *(uint *)(pauVar17[0xb] + 8) = uVar8;
                  if (0x1000 < uVar37) {
                    if (uVar37 < 0x2001) {
                      local_128 = CONCAT44(local_128._4_4_,uVar8);
                    }
                    else {
                      local_128 = CONCAT44(local_128._4_4_,0x2000);
                    }
                  }
                  goto LAB_1400215f6;
                }
              }
            }
            *(undefined4 *)(pauVar17[0xb] + 8) = uVar30;
          }
LAB_1400215f6:
          lVar12 = *(longlong *)pauVar17[0xd];
          pbVar21 = (byte *)FUN_14001c3f0(lVar12,"nolock");
          if (pbVar21 == (byte *)0x0) {
            bVar5 = false;
          }
          else {
            bVar5 = FUN_14001c5d0(pbVar21,'\0');
          }
          pauVar17[1][1] = bVar5;
          if ((!bVar39) ||
             ((pbVar21 = (byte *)FUN_14001c3f0(lVar12,"immutable"), pbVar21 != (byte *)0x0 &&
              (bVar39 = FUN_14001c5d0(pbVar21,'\0'), bVar39)))) {
            uVar8 = 1;
            goto LAB_140021658;
          }
          uVar30 = (undefined4)CONCAT71((int7)((ulonglong)lVar12 >> 8),1);
          uVar33 = 0;
          goto LAB_14002166d;
        }
        uVar31 = (ulonglong)uVar8;
LAB_14002168a:
        plVar10 = *(longlong **)(pauVar17[4] + 8);
        if (*plVar10 != 0) {
          (**(code **)(*plVar10 + 8))(plVar10);
          *plVar10 = 0;
        }
        plVar10 = local_70;
        puVar2 = *(ulonglong **)pauVar17[0x11];
        if (puVar2 != (ulonglong *)0x0) {
          if ((puVar2 < DAT_14011eb00) || (DAT_14011eb08 <= puVar2)) {
            iVar7 = (*DAT_14011ca60)(puVar2);
            _DAT_14011e7b0 = _DAT_14011e7b0 - iVar7;
            if (DAT_14011ca28 != 0) {
              iVar7 = (*DAT_14011ca60)(puVar2);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar2);
          }
          else {
            DAT_14011e7a8 = DAT_14011e7a8 + -1;
            *puVar2 = (ulonglong)DAT_14011eb18;
            DAT_14011eb20 = DAT_14011eb20 + 1;
            DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
            DAT_14011eb18 = puVar2;
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar7 = (*DAT_14011ca60)(pauVar17);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pauVar17);
      }
      else {
LAB_140021658:
        *(undefined2 *)(pauVar17[1] + 5) = 0x401;
        pauVar17[1][1] = 1;
        bVar36 = (byte)uVar8 & 1;
        uVar33 = 1;
        uVar30 = 0;
LAB_14002166d:
        uVar22 = FUN_140021d10((longlong)pauVar17,(uint *)&local_128,0xffffffff);
        uVar31 = uVar22 & 0xffffffff;
        if ((int)uVar22 != 0) goto LAB_14002168a;
        local_48 = CONCAT44(local_48._4_4_,uVar30);
        pcVar23 = (code *)0x0;
        if (local_a0 == 0) {
          pcVar23 = FUN_140022450;
        }
        puVar13 = *(undefined8 **)(pauVar17[0x11] + 8);
        puVar13[4] = 0;
        puVar13[5] = 0;
        puVar13[6] = 0;
        puVar13[7] = 0;
        puVar13[2] = 0;
        puVar13[3] = 0;
        *puVar13 = 0;
        puVar13[1] = 0;
        puVar13[8] = 0;
        *(byte *)((longlong)puVar13 + 0x2c) = (byte)(local_a0 >> 1) ^ 1;
        *(undefined1 *)((longlong)puVar13 + 0x2d) = 2;
        puVar13[6] = pcVar23;
        puVar13[7] = pauVar17;
        *(undefined4 *)((longlong)puVar13 + 0x1c) = 100;
        *(undefined4 *)(puVar13 + 4) = 1;
        *(undefined4 *)((longlong)puVar13 + 0x24) = 1;
        *(undefined4 *)(puVar13 + 5) = 0x88;
        local_50 = (undefined8 *)CONCAT44(local_50._4_4_,(uint)local_128);
        lVar12 = (*DAT_14011caf0)();
        if (lVar12 == 0) {
          uVar31 = 7;
          goto LAB_14002168a;
        }
        uVar31 = (ulonglong)*(int *)((longlong)puVar13 + 0x1c);
        if ((longlong)uVar31 < 0) {
          uVar31 = uVar31 * -0x400;
          uVar22 = (longlong)*(int *)(puVar13 + 5) + (longlong)*(int *)((longlong)puVar13 + 0x24);
          if ((uVar31 | uVar22) >> 0x20 == 0) {
            uVar22 = (uVar31 & 0xffffffff) / (uVar22 & 0xffffffff);
          }
          else {
            uVar22 = (longlong)uVar31 / (longlong)uVar22;
          }
          uVar31 = 1000000000;
          if ((longlong)uVar22 < 1000000000) {
            uVar31 = uVar22;
          }
        }
        local_68 = CONCAT44(local_68._4_4_,uVar6);
        uVar6 = local_9c & 1;
        (*DAT_14011caf8)(lVar12,uVar31);
        if (puVar13[8] != 0) {
          (*DAT_14011cb28)();
        }
        puVar13[8] = lVar12;
        *(undefined4 *)((longlong)puVar13 + 0x24) = local_50._0_4_;
        (*pauVar17)[10] = (byte)uVar6 ^ 1;
        *(undefined4 *)(pauVar17[0xb] + 0xc) = 0x3fffffff;
        pauVar17[1][0] = uVar33;
        (*pauVar17)[8] = uVar33;
        pauVar17[1][7] = uVar33;
        pauVar17[1][3] = (char)local_90;
        pauVar17[1][2] = bVar36;
        (*pauVar17)[0xb] = uVar33;
        if ((char)local_48 == '\0') {
          *(undefined2 *)pauVar17[0xb] = 0x88;
          *(undefined8 *)(pauVar17[0xc] + 8) = 0xffffffffffffffff;
          plVar10 = local_70;
          uVar8 = 0x200;
        }
        else {
          *(undefined4 *)(*pauVar17 + 0xc) = 0xa020001;
          *(undefined2 *)pauVar17[0xb] = 0x88;
          *(undefined8 *)(pauVar17[0xc] + 8) = 0xffffffffffffffff;
          uVar31 = (**(code **)(**(longlong **)(pauVar17[4] + 8) + 0x60))();
          plVar10 = local_70;
          uVar8 = 0x200;
          if ((uVar31 & 0x1000) == 0) {
            pcVar23 = *(code **)(**(longlong **)(pauVar17[4] + 8) + 0x58);
            if (pcVar23 == (code *)0x0) {
              uVar8 = 0x1000;
            }
            else {
              uVar9 = (*pcVar23)();
              uVar37 = 0x10000;
              if (uVar9 < 0x10000) {
                uVar37 = uVar9;
              }
              uVar8 = 0x200;
              if (0x1f < (int)uVar9) {
                uVar8 = uVar37;
              }
            }
          }
        }
        lVar12 = local_58;
        *(uint *)(pauVar17[0xb] + 8) = uVar8;
        uVar33 = 2;
        if (uVar6 == 0) {
          uVar33 = 4;
          local_a0 = local_a0 | (uint)local_68;
          if (local_a0 != 0) goto LAB_1400219f2;
        }
        else {
LAB_1400219f2:
          (*pauVar17)[9] = uVar33;
        }
        *(code **)pauVar17[0x10] = FUN_140021c80;
        iVar7 = *(int *)pauVar17[3];
        if (iVar7 == 0) {
          if (pauVar17[1][0xb] == '\0') {
            pcVar23 = FUN_140026150;
          }
          else {
            pcVar23 = FUN_140025ef0;
          }
        }
        else {
          pcVar23 = FUN_140025ee0;
        }
        *(code **)(pauVar17[0x10] + 8) = pcVar23;
        *plVar11 = (longlong)pauVar17;
        local_128 = *(longlong *)(local_58 + 0x40);
        *(longlong *)pauVar17[10] = local_128;
        puVar13 = *(undefined8 **)(pauVar17[4] + 8);
        piVar3 = (int *)*puVar13;
        if ((piVar3 != (int *)0x0) && (2 < *piVar3)) {
          pauVar17[1][0xb] = 0 < local_128;
          pcVar23 = FUN_140026150;
          if (0 < local_128) {
            pcVar23 = FUN_140025ef0;
          }
          pcVar24 = FUN_140025ee0;
          if (iVar7 == 0) {
            pcVar24 = pcVar23;
          }
          *(code **)(pauVar17[0x10] + 8) = pcVar24;
          (**(code **)(piVar3 + 0x14))(puVar13,0x12,&local_128);
          pauVar17 = (undefined1 (*) [16])*plVar11;
        }
        local_d8 = 0;
        uStack_d0 = 0;
        local_e8 = 0;
        uStack_e0 = 0;
        local_f8 = 0;
        uStack_f0 = 0;
        local_108 = 0;
        uStack_100 = 0;
        local_118 = 0;
        uStack_110 = 0;
        local_128 = 0;
        uStack_120 = 0;
        local_c8 = 0;
        lVar28 = **(longlong **)(pauVar17[4] + 8);
        if (((lVar28 == 0) ||
            (uVar6 = (**(code **)(lVar28 + 0x10))(*(longlong **)(pauVar17[4] + 8),&local_128,100,0),
            uVar6 == 0x20a)) || (uVar31 = (ulonglong)uVar6, uVar6 == 0)) {
          puVar13 = local_60;
          *(char *)(plVar11 + 4) = (char)local_9c;
          plVar11[1] = lVar12;
          lVar28 = *plVar11;
          *(code **)(lVar28 + 0xe0) = FUN_140021cb0;
          *(longlong **)(lVar28 + 0xe8) = plVar11;
          lVar4 = **(longlong **)(lVar28 + 0x48);
          if (lVar4 != 0) {
            (**(code **)(lVar4 + 0x50))(*(longlong **)(lVar28 + 0x48),0xf,lVar28 + 0xe0);
            lVar28 = *plVar11;
          }
          plVar10[1] = (longlong)plVar11;
          plVar11[2] = 0;
          plVar11[3] = 0;
          if (*(char *)(lVar28 + 0x12) != '\0') {
            *(byte *)(plVar11 + 5) = *(byte *)(plVar11 + 5) | 1;
          }
          iVar7 = ((uint)local_118 & 0xff) * 0x100;
          uVar6 = (uint)local_118._1_1_ * 0x10000 + iVar7;
          *(uint *)((longlong)plVar11 + 0x34) = uVar6;
          if (((iVar7 + (uint)local_118._1_1_ * 0x10000) - 0x10001 < 0xffff01ff) ||
             ((uVar6 + 0x1ffff & uVar6) != 0)) {
            *(uint *)((longlong)local_b0 + 0x34) = 0;
            uVar6 = 0;
            if (local_78 != (char *)0x0 && (byte)local_84 == '\0') {
              *(undefined2 *)((longlong)plVar11 + 0x21) = 0;
            }
          }
          else {
            uVar6 = (uint)local_118._4_1_;
            *(ushort *)(plVar11 + 5) = *(ushort *)(plVar11 + 5) | 2;
            *(bool *)((longlong)plVar11 + 0x21) = local_f8._4_4_ != 0;
            *(bool *)((longlong)plVar11 + 0x22) = (int)local_e8 != 0;
          }
          uVar31 = FUN_140021d10(lVar28,(uint *)((longlong)local_b0 + 0x34),uVar6);
          if ((int)uVar31 == 0) {
            *(uint *)(plVar11 + 7) = *(int *)((longlong)plVar11 + 0x34) - uVar6;
            *(undefined4 *)(plVar11 + 0xd) = 1;
            if (*(char *)((longlong)plVar10 + 0x11) == '\0') goto LAB_140021bfb;
            plVar11[0xe] = (longlong)DAT_14011eb28;
            DAT_14011eb28 = plVar11;
            goto LAB_1400210ff;
          }
          uVar31 = uVar31 & 0xffffffff;
          goto LAB_14002183e;
        }
      }
      puVar13 = local_60;
    }
  }
LAB_14002183e:
  if ((longlong *)*plVar11 != (longlong *)0x0) {
    FUN_1400220b0((longlong *)*plVar11,0);
  }
  if (DAT_14011ca28 != 0) {
    iVar7 = (*DAT_14011ca60)(plVar11);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar11);
joined_r0x000140020ded:
  if (DAT_14011ca28 != 0) {
    iVar7 = (*DAT_14011ca60)(plVar10);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(plVar10);
  *puVar13 = 0;
  return uVar31;
LAB_140021020:
  plVar11 = (longlong *)plVar11[0xe];
  lVar12 = local_48;
  local_48 = lVar28;
  goto joined_r0x000140021005;
LAB_140021140:
  do {
    plVar20 = plVar26;
    plVar26 = (longlong *)plVar20[5];
  } while ((longlong *)plVar20[5] != (longlong *)0x0);
  if ((ulonglong)plVar10[1] < (ulonglong)plVar20[1]) {
    plVar10[4] = (longlong)plVar20;
    plVar10[5] = 0;
    plVar20[5] = (longlong)plVar10;
  }
  else {
    plVar26 = (longlong *)0x0;
    do {
      plVar19 = plVar20;
      plVar20 = (longlong *)plVar19[4];
      if (plVar20 == (longlong *)0x0) {
        lVar12 = 0x20;
        plVar20 = plVar10;
        plVar35 = plVar19;
        goto LAB_1400215d9;
      }
    } while ((ulonglong)plVar20[1] < (ulonglong)plVar10[1]);
    plVar10[4] = (longlong)plVar20;
    lVar12 = 0x28;
    plVar26 = plVar19;
    plVar35 = plVar10;
LAB_1400215d9:
    *(longlong **)((longlong)plVar10 + lVar12) = plVar26;
    plVar20[5] = (longlong)plVar35;
    plVar19[4] = (longlong)plVar10;
  }
  goto LAB_140021bfb;
}

