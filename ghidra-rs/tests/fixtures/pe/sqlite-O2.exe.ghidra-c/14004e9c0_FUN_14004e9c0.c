
uint FUN_14004e9c0(longlong *param_1,longlong *param_2,longlong **param_3,longlong *param_4,
                  undefined8 param_5,undefined8 *param_6,longlong *param_7)

{
  ushort *puVar1;
  longlong *plVar2;
  uint *puVar3;
  uint *puVar4;
  byte bVar5;
  undefined1 auVar6 [8];
  undefined1 auVar7 [8];
  int iVar8;
  byte *pbVar9;
  undefined8 *puVar10;
  ulonglong uVar11;
  longlong *plVar12;
  uint uVar13;
  uint uVar14;
  byte *pbVar15;
  longlong **pplVar16;
  longlong lVar17;
  longlong lVar18;
  longlong **pplVar19;
  longlong lVar20;
  longlong *local_1d8;
  undefined8 uStack_1d0;
  longlong *local_1c8;
  undefined1 auStack_1c0 [8];
  ulonglong local_1b8;
  undefined8 uStack_1b0;
  undefined8 local_1a8;
  undefined8 uStack_1a0;
  undefined8 local_198;
  undefined8 uStack_190;
  undefined8 local_188;
  undefined8 uStack_180;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined8 uStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  longlong lStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  longlong *plStack_68;
  undefined8 local_60;
  undefined8 uStack_58;
  undefined8 local_50;
  longlong *local_48;
  
  bVar5 = (byte)param_4;
  local_48 = (longlong *)0x0;
  local_128 = 0;
  uStack_120 = 0;
  local_138 = 0;
  uStack_130 = 0;
  local_148 = 0;
  uStack_140 = 0;
  local_158 = 0;
  uStack_150 = 0;
  local_168 = 0;
  uStack_160 = 0;
  local_178 = 0;
  uStack_170 = 0;
  local_188 = 0;
  uStack_180 = 0;
  local_198 = 0;
  uStack_190 = 0;
  local_1a8 = 0;
  uStack_1a0 = 0;
  local_1b8 = 0;
  uStack_1b0 = 0;
  local_1c8 = (longlong *)0x0;
  auStack_1c0 = (undefined1  [8])0x0;
  local_1d8 = (longlong *)0x0;
  uStack_1d0 = 0;
  local_118 = 0;
  local_e0 = 0;
  uStack_d8 = 0;
  local_d0 = 0;
  uStack_c8 = 0;
  local_c0 = 0;
  uStack_b8 = 0;
  lStack_a8 = 0;
  local_a0 = 0;
  uStack_98 = 0;
  local_90 = 0;
  uStack_88 = 0;
  local_80 = 0;
  uStack_78 = 0;
  local_70 = 0;
  plStack_68 = (longlong *)0x0;
  local_60 = 0;
  uStack_58 = 0;
  local_50 = 0;
  local_b0 = param_5;
  if (((ulonglong)param_4 & 1) != 0) {
    local_1b8 = 0x100000000;
    *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
    *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
  }
  local_1b8 = (ulonglong)CONCAT15(bVar5 >> 2,(undefined5)local_1b8) & 0xffff01ffffffffff;
  pbVar15 = (byte *)param_2;
  pplVar16 = param_3;
  if ((*(char *)((longlong)param_1 + 0x6b) == '\0') &&
     (lVar20 = param_1[5], 0 < (longlong)(int)lVar20)) {
    lVar17 = param_1[4];
    pbVar15 = (byte *)0x0;
    do {
      pplVar16 = (longlong **)((longlong)pbVar15 * 0x20);
      param_4 = *(longlong **)(lVar17 + 8 + (longlong)pplVar16);
      if (param_4 != (longlong *)0x0) {
        lVar18 = param_4[1];
        *(longlong *)(lVar18 + 8) = *param_4;
        if (*(char *)((longlong)param_4 + 0x11) != '\0') {
          if ((*(longlong **)(lVar18 + 0x80) != param_4) && ((*(byte *)(lVar18 + 0x28) & 0x40) != 0)
             ) {
LAB_14004ebfc:
            uVar13 = 0x106;
            FUN_14000a390(param_1,0x106,0x1400ff809);
            goto LAB_14004f005;
          }
          for (puVar10 = *(undefined8 **)(lVar18 + 0x78); puVar10 != (undefined8 *)0x0;
              puVar10 = (undefined8 *)puVar10[2]) {
            if ((((longlong *)*puVar10 != param_4) && (*(int *)(puVar10 + 1) == 1)) &&
               (*(char *)((longlong)puVar10 + 0xc) != '\x01')) goto LAB_14004ebfc;
          }
        }
      }
      pbVar15 = pbVar15 + 1;
    } while (pbVar15 != (byte *)(longlong)(int)lVar20);
  }
  plVar12 = (longlong *)param_1[0x49];
  if (plVar12 != (longlong *)0x0) {
    param_1[0x49] = 0;
    for (lVar20 = param_1[1]; lVar20 != 0; lVar20 = *(longlong *)(lVar20 + 0x10)) {
      uVar13 = *(uint *)(lVar20 + 0xd0) & 0xfffffffc | 1;
      pbVar15 = (byte *)(ulonglong)uVar13;
      *(uint *)(lVar20 + 0xd0) = uVar13;
    }
    do {
      plVar2 = (longlong *)plVar12[5];
      FUN_140030100(plVar12);
      plVar12 = plVar2;
    } while (plVar2 != (longlong *)0x0);
  }
  iVar8 = (int)param_3;
  local_1d8 = param_1;
  if ((iVar8 < 0) ||
     ((uVar11 = (ulonglong)param_3 & 0xffffffff, iVar8 != 0 &&
      (*(char *)((longlong)param_2 + (uVar11 - 1)) == '\0')))) {
    pplVar16 = &local_48;
    pbVar15 = (byte *)param_2;
    FUN_140015100((undefined **)&local_1d8,(byte *)param_2,(double *)pplVar16);
    goto LAB_14004ec98;
  }
  if (*(int *)((longlong)param_1 + 0x8c) < iVar8) {
    FUN_14000a390(param_1,0x12,0x1400ff827);
    uVar13 = FUN_1400303b0(param_1,0x12);
LAB_14004f005:
    FUN_1400123c0((longlong *)&local_1d8);
    return uVar13;
  }
  if (param_2 == (longlong *)0x0) {
LAB_14004ec8e:
    lStack_a8 = uVar11 + (longlong)param_2;
  }
  else {
    pbVar15 = (byte *)(uVar11 + 1);
    pbVar9 = (byte *)FUN_14001cfd0((longlong)param_1,(ulonglong)pbVar15);
    if (pbVar9 == (byte *)0x0) goto LAB_14004ec8e;
    FUN_1400d2d90((undefined8 *)pbVar9,param_2,uVar11);
    pbVar9[uVar11] = 0;
    pplVar16 = &local_48;
    pbVar15 = pbVar9;
    FUN_140015100((undefined **)&local_1d8,pbVar9,(double *)pplVar16);
    lStack_a8 = (lStack_a8 - (longlong)pbVar9) + (longlong)param_2;
    if (param_1[0x60] == 0) {
      if (pbVar9 < (byte *)param_1[0x3e]) {
        if (pbVar9 < (byte *)param_1[0x3c]) {
          if (pbVar9 < (byte *)param_1[0x3d]) goto LAB_14004efa1;
          *(longlong *)pbVar9 = param_1[0x39];
          param_1[0x39] = (longlong)pbVar9;
        }
        else {
          *(longlong *)pbVar9 = param_1[0x3b];
          param_1[0x3b] = (longlong)pbVar9;
        }
      }
      else {
LAB_14004efa1:
        if (DAT_14011ca28 != 0) {
          iVar8 = (*DAT_14011ca60)(pbVar9);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(pbVar9);
      }
    }
    else {
      FUN_14001cf80((longlong)param_1,(ulonglong)pbVar9);
      pbVar15 = pbVar9;
    }
  }
LAB_14004ec98:
  plVar12 = local_1c8;
  if (param_7 != (longlong *)0x0) {
    *param_7 = lStack_a8;
  }
  if ((*(char *)((longlong)param_1 + 0xc5) != '\0') || (local_1c8 == (longlong *)0x0))
  goto LAB_14004ed1a;
  *(byte *)((longlong)local_1c8 + 0xcc) = bVar5;
  if (-1 < (char)bVar5) {
    *(undefined4 *)((longlong)local_1c8 + 0x11c) = 0;
  }
  if (param_2 == (longlong *)0x0) {
LAB_14004ed11:
    param_2 = (longlong *)pbVar15;
    puVar10 = (undefined8 *)0x0;
  }
  else {
    pplVar19 = (longlong **)(longlong)((int)lStack_a8 - (int)param_2);
    pbVar15 = (byte *)((longlong)pplVar19 + 1);
    puVar10 = FUN_14001cfd0(*local_1c8,(ulonglong)pbVar15);
    if (puVar10 == (undefined8 *)0x0) goto LAB_14004ed11;
    pplVar16 = pplVar19;
    FUN_1400d2d90(puVar10,param_2,(ulonglong)pplVar19);
    *(undefined1 *)((longlong)puVar10 + (longlong)pplVar19) = 0;
  }
  plVar12[0x1f] = (longlong)puVar10;
  pbVar15 = (byte *)param_2;
LAB_14004ed1a:
  auVar6 = auStack_1c0;
  plVar12 = local_1d8;
  if (*(char *)((longlong)param_1 + 99) == '\0') {
    if ((auStack_1c0._0_4_ == 0) || (auStack_1c0._0_4_ == 0x65)) {
      *param_6 = local_1c8;
      *(undefined4 *)(param_1 + 10) = 0;
      plVar12 = (longlong *)param_1[0x32];
      uVar13 = 0;
      if (plVar12 == (longlong *)0x0) goto LAB_14004f0a8;
      if ((*(byte *)((longlong)plVar12 + 9) & 0x24) == 0) {
        *(undefined2 *)(plVar12 + 1) = 1;
        goto LAB_14004f0a8;
      }
      FUN_140032c20(plVar12);
      goto LAB_14004f0a8;
    }
  }
  else {
    auStack_1c0._0_4_ = 7;
    auVar7 = auStack_1c0;
    auStack_1c0._6_2_ = auVar6._6_2_;
    auStack_1c0._0_5_ = auVar7._0_5_;
    auStack_1c0[5] = 0;
  }
  if ((auStack_1c0[5] != '\0') && (0 < (int)local_1d8[5])) {
    lVar20 = 0;
    do {
      lVar17 = plVar12[4];
      puVar3 = *(uint **)(lVar17 + 8 + lVar20 * 0x20);
      if (puVar3 != (uint *)0x0) {
        uVar13 = puVar3[4];
        if ((char)uVar13 == '\0') {
          pbVar15 = (byte *)0x0;
          pplVar16 = (longlong **)0x0;
          uVar11 = FUN_14000ae00(puVar3,0,(uint *)0x0,param_4);
          iVar8 = (int)uVar11;
          if (iVar8 != 0) {
            if ((iVar8 == 7) || (iVar8 == 0xc0a)) {
              if ((*(char *)((longlong)plVar12 + 99) == '\0') &&
                 (*(char *)((longlong)plVar12 + 100) == '\0')) {
                *(undefined1 *)((longlong)plVar12 + 99) = 1;
                if (0 < *(int *)((longlong)plVar12 + 0xe4)) {
                  *(undefined4 *)(plVar12 + 0x33) = 1;
                }
                *(int *)(plVar12 + 0x34) = (int)plVar12[0x34] + 1;
                *(undefined2 *)((longlong)plVar12 + 0x1a4) = 0;
                if (plVar12[0x2c] != 0) {
                  *(undefined4 *)(plVar12[0x2c] + 0x18) = 7;
                }
              }
              auStack_1c0._0_4_ = 7;
            }
            break;
          }
          lVar17 = plVar12[4];
        }
        lVar18 = *(longlong *)(puVar3 + 2);
        *(undefined8 *)(lVar18 + 8) = *(undefined8 *)puVar3;
        uVar14 = *(uint *)(*(longlong *)(*(longlong *)(lVar18 + 0x18) + 0x50) + 0x28);
        uVar14 = uVar14 >> 0x18 | (uVar14 & 0xff0000) >> 8 | (uVar14 & 0xff00) << 8 | uVar14 << 0x18
        ;
        pbVar15 = (byte *)(ulonglong)uVar14;
        puVar4 = *(uint **)(lVar17 + 0x18 + lVar20 * 0x20);
        if (uVar14 != *puVar4) {
          pbVar9 = (byte *)((longlong)puVar4 + 0x72);
          *pbVar9 = *pbVar9 | 8;
          puVar1 = (ushort *)(*(longlong *)(lVar17 + 0x38) + 0x72);
          *puVar1 = *puVar1 | 8;
          *(byte *)((longlong)plVar12 + 0x2c) = *(byte *)((longlong)plVar12 + 0x2c) & 0xef;
          if (((int)plVar12[9] == 0) && (iVar8 = (int)plVar12[5], 0 < iVar8)) {
            lVar17 = 0x18;
            lVar18 = 0;
            do {
              if ((*(byte *)(*(longlong *)(plVar12[4] + lVar17) + 0x72) & 8) != 0) {
                FUN_1400437e0(*(longlong *)(plVar12[4] + lVar17));
                iVar8 = (int)plVar12[5];
              }
              lVar18 = lVar18 + 1;
              lVar17 = lVar17 + 0x20;
            } while (lVar18 < iVar8);
          }
          auStack_1c0._0_4_ = 0x11;
        }
        if ((char)uVar13 == '\0') {
          *(undefined8 *)(*(longlong *)(puVar3 + 2) + 8) = *(undefined8 *)puVar3;
          pbVar15 = (byte *)0x0;
          uVar11 = FUN_14000c080((longlong *)puVar3,(char *)0x0,pplVar16,param_4);
          if ((int)uVar11 == 0) {
            pbVar15 = (byte *)0x0;
            FUN_14000bf60((longlong *)puVar3,0);
          }
        }
      }
      lVar20 = lVar20 + 1;
    } while (lVar20 < (int)plVar12[5]);
  }
  plVar12 = local_1c8;
  if (local_1c8 != (longlong *)0x0) {
    if ((*(int *)((longlong)local_1c8 + 0x24) == 0x319c2973) ||
       (*(int *)((longlong)local_1c8 + 0x24) == 0x2df20da3)) {
      FUN_14000ce70(local_1c8,pbVar15,(longlong)pplVar16,param_4);
    }
    FUN_1400302c0(plVar12);
  }
  plVar12 = local_48;
  uVar13 = auStack_1c0._0_4_;
  if (local_48 == (longlong *)0x0) {
    *(undefined4 *)(param_1 + 10) = auStack_1c0._0_4_;
    if ((auStack_1c0._0_4_ == 0) && (param_1[0x32] == 0)) {
      uVar13 = 0;
      goto LAB_14004f0a8;
    }
    FUN_140020a40(param_1,auStack_1c0._0_4_);
    goto LAB_14004f0a8;
  }
  FUN_14000a390(param_1,auStack_1c0._0_4_,0x1400fd3c2);
  if (param_1 != (longlong *)0x0) goto LAB_14004f024;
  do {
    if (DAT_14011ca28 != 0) {
      iVar8 = (*DAT_14011ca60)(plVar12);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(plVar12);
LAB_14004f0a8:
    while( true ) {
      if (plStack_68 == (longlong *)0x0) goto LAB_14004f005;
      plVar2 = plStack_68 + 1;
      plVar12 = plStack_68;
      plStack_68 = (longlong *)*plVar2;
      if (param_1 == (longlong *)0x0) break;
LAB_14004f024:
      if (param_1[0x60] == 0) {
        if ((longlong *)param_1[0x3e] <= plVar12) break;
        if (plVar12 < (longlong *)param_1[0x3c]) {
          if (plVar12 < (longlong *)param_1[0x3d]) break;
          *plVar12 = param_1[0x39];
          param_1[0x39] = (longlong)plVar12;
        }
        else {
          *plVar12 = param_1[0x3b];
          param_1[0x3b] = (longlong)plVar12;
        }
      }
      else {
        FUN_14001cf80((longlong)param_1,(ulonglong)plVar12);
      }
    }
  } while( true );
}

