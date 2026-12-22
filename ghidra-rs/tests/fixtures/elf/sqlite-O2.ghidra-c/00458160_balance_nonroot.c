
/* WARNING: Restarted to delay deadcode elimination for space: stack */

uint balance_nonroot(long param_1,uint param_2,long param_3,int param_4,int param_5)

{
  ulong uVar1;
  ushort *puVar2;
  byte *pbVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  ushort uVar7;
  undefined2 uVar8;
  code *pcVar9;
  char *pcVar10;
  undefined1 auVar11 [14];
  undefined1 auVar12 [14];
  undefined1 auVar13 [14];
  undefined1 auVar14 [14];
  uint6 uVar15;
  undefined1 auVar16 [14];
  undefined1 auVar17 [14];
  undefined1 auVar18 [14];
  undefined1 auVar19 [14];
  undefined1 auVar20 [14];
  undefined1 auVar21 [14];
  ushort uVar22;
  ushort uVar23;
  short sVar24;
  uint uVar25;
  uint uVar26;
  int iVar27;
  int iVar28;
  int iVar29;
  int iVar30;
  int iVar31;
  undefined1 *puVar32;
  undefined8 *puVar33;
  undefined8 *puVar34;
  ulong uVar35;
  long lVar36;
  long lVar37;
  undefined8 uVar38;
  uint *puVar39;
  long lVar40;
  int iVar41;
  int iVar42;
  undefined1 (*pauVar43) [16];
  undefined8 *puVar44;
  ulong *puVar45;
  uint *puVar46;
  uint *extraout_RDX;
  void *pvVar47;
  uint uVar48;
  uint uVar49;
  long lVar50;
  undefined1 (*pauVar51) [16];
  undefined4 *puVar52;
  uint uVar53;
  undefined1 (*pauVar54) [16];
  undefined4 *puVar55;
  long lVar56;
  ulong uVar57;
  ulong *puVar58;
  long lVar59;
  uint *puVar60;
  ulong uVar61;
  long lVar62;
  uint uVar63;
  long lVar64;
  short *psVar65;
  int iVar66;
  long in_FS_OFFSET;
  bool bVar67;
  undefined1 auVar68 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  undefined1 auVar71 [16];
  ulong local_2e8;
  long *local_2d8;
  uint *local_2d0;
  long local_2b8;
  ulong local_2a0;
  uint *local_288;
  uint local_268;
  uint *local_260;
  long local_240;
  uint local_1f0;
  uint local_1ec;
  ulong local_1e8 [4];
  undefined2 local_1c2 [5];
  long local_1b8 [2];
  uint local_1a8 [8];
  uint local_188 [8];
  uint local_168 [8];
  uint local_148 [8];
  uint local_128 [8];
  ulong local_108 [10];
  uint local_b8 [2];
  ulong local_b0;
  long local_a8;
  long local_a0;
  undefined8 auStack_98 [6];
  uint local_68 [8];
  undefined4 local_45;
  undefined1 local_41;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_45 = 0;
  local_41 = 0;
  puVar60 = local_b8;
  for (lVar36 = 0xd; lVar36 != 0; lVar36 = lVar36 + -1) {
    puVar60[0] = 0;
    puVar60[1] = 0;
    puVar60 = puVar60 + 2;
  }
  if (param_3 == 0) {
    uVar26 = 7;
    goto LAB_004583ba;
  }
  lVar36 = *(long *)(param_1 + 0x48);
  uVar48 = (uint)*(byte *)(param_1 + 0xc) + (uint)*(ushort *)(param_1 + 0x18);
  if (uVar48 < 2) {
    iVar30 = 0;
    lVar50 = *(long *)(param_1 + 0x50);
    uVar25 = uVar48;
LAB_00458c68:
    local_260 = (uint *)(lVar50 + 8 + (ulong)*(byte *)(param_1 + 9));
  }
  else {
    iVar30 = 0;
    if (param_2 != 0) {
      iVar30 = (param_2 - 2) + param_5;
      if (uVar48 != param_2) {
        iVar30 = param_2 - 1;
      }
    }
    uVar25 = 2 - param_5;
    uVar48 = iVar30 + uVar25;
    uVar26 = uVar48 - *(byte *)(param_1 + 0xc);
    lVar50 = *(long *)(param_1 + 0x50);
    if (*(ushort *)(param_1 + 0x18) == uVar26) goto LAB_00458c68;
    uVar22 = *(ushort *)(*(long *)(param_1 + 0x60) + (long)(int)(uVar26 * 2));
    local_260 = (uint *)((ulong)((uVar22 << 8 | uVar22 >> 8) & *(ushort *)(param_1 + 0x1a)) + lVar50
                        );
  }
  lVar37 = (long)(int)uVar25;
  uVar26 = 0;
  iVar27 = 0;
  uVar49 = *local_260;
  local_1ec = uVar49 >> 0x18 | (uVar49 & 0xff0000) >> 8 | (uVar49 & 0xff00) << 8 | uVar49 << 0x18;
  local_2d8 = local_1b8 + (int)(uVar25 - 1);
  local_2d0 = local_168 + (int)(uVar25 - 1);
  puVar58 = local_108 + lVar37;
  lVar50 = lVar37;
  while( true ) {
    uVar48 = uVar48 - 1;
    iVar66 = (int)lVar50;
    if (uVar26 != 0) break;
    local_1f0 = getAndInitPage(lVar36,local_1ec,puVar58,0,0);
    if (local_1f0 != 0) {
      uVar26 = local_1f0;
      goto LAB_00458315;
    }
    uVar35 = *puVar58;
    if ((*(int *)(uVar35 + 0x14) < 0) && (local_1f0 = btreeComputeFreeSpace(uVar35), local_1f0 != 0)
       ) {
      uVar26 = 0xb;
      __memset_chk(local_108,0,lVar50 * 8,0x18);
      iVar27 = 0;
      goto LAB_00458334;
    }
    uVar26 = local_1f0;
    iVar27 = iVar27 + 4 + (uint)*(ushort *)(uVar35 + 0x18);
    if (iVar66 == 0) {
      uVar26 = iVar27 + 3U & 0xfffffffc;
      local_240 = sqlite3Malloc((long)(int)(*(int *)(lVar36 + 0x34) + uVar26 * 10));
      uVar35 = local_108[0];
      local_a8 = local_240;
      if (local_240 != 0) {
        iVar27 = 0;
        lVar62 = local_240 + (long)(int)uVar26 * 8;
        lVar50 = lVar62 + (long)(int)uVar26 * 2;
        local_b0 = local_108[0];
        bVar4 = *(byte *)(local_108[0] + 8);
        uVar22 = (ushort)bVar4;
        uVar26 = (uint)*(byte *)(local_108[0] + 2);
        bVar67 = uVar26 == 0;
        lVar64 = 0;
        local_a0 = lVar62;
        goto LAB_004586b0;
      }
      uVar26 = 7;
      iVar27 = 0;
      goto LAB_00458334;
    }
    pcVar9 = *(code **)(param_1 + 0x78);
    if ((*(byte *)(param_1 + 0xc) == 0) || (*(ushort *)(param_1 + 0x1c) != uVar48)) {
      uVar22 = *(ushort *)
                (*(long *)(param_1 + 0x60) + (long)(int)((uVar48 - *(byte *)(param_1 + 0xc)) * 2));
      puVar60 = (uint *)((ulong)((uVar22 << 8 | uVar22 >> 8) & *(ushort *)(param_1 + 0x1a)) +
                        *(long *)(param_1 + 0x50));
      *local_2d8 = (long)puVar60;
      uVar49 = *puVar60;
      local_1ec = uVar49 >> 0x18 | (uVar49 & 0xff0000) >> 8 | (uVar49 & 0xff00) << 8 |
                  uVar49 << 0x18;
      uVar22 = (*pcVar9)(param_1,puVar60);
      *local_2d0 = (uint)uVar22;
      if (((*(byte *)(lVar36 + 0x28) & 0xc) != 0) &&
         (iVar41 = (int)puVar60 - *(int *)(param_1 + 0x50),
         (int)((uint)uVar22 + iVar41) <= *(int *)(lVar36 + 0x38))) {
        memcpy((void *)(param_3 + iVar41),puVar60,(ulong)uVar22);
        *local_2d8 = (long)puVar60 + (param_3 - *(long *)(param_1 + 0x50));
      }
      if (uVar26 != 0) {
        iVar66 = iVar66 + -1;
        goto LAB_00458315;
      }
      dropCell_part_0(param_1,uVar48 - *(byte *)(param_1 + 0xc),uVar22);
      uVar26 = local_1f0;
    }
    else {
      puVar60 = *(uint **)(param_1 + 0x28);
      *local_2d8 = (long)puVar60;
      uVar49 = *puVar60;
      local_1ec = uVar49 >> 0x18 | (uVar49 & 0xff0000) >> 8 | (uVar49 & 0xff00) << 8 |
                  uVar49 << 0x18;
      uVar22 = (*pcVar9)(param_1);
      *(undefined1 *)(param_1 + 0xc) = 0;
      *local_2d0 = (uint)uVar22;
    }
    local_2d8 = local_2d8 + -1;
    lVar50 = lVar50 + -1;
    puVar58 = puVar58 + -1;
    local_2d0 = local_2d0 + -1;
  }
LAB_00458315:
  __memset_chk(local_108,0,(long)(iVar66 + 1) << 3,0x18);
  iVar27 = 0;
  goto LAB_00458334;
LAB_004586b0:
  uVar48 = local_b8[0];
  uVar61 = local_108[lVar64];
  pcVar10 = *(char **)(uVar61 + 0x50);
  if (*pcVar10 != **(char **)(uVar35 + 0x50)) goto LAB_00458f15;
  uVar23 = *(ushort *)(uVar61 + 0x18);
  lVar56 = (long)(int)local_b8[0];
  uVar6 = *(ushort *)(uVar61 + 0x1a);
  uVar7 = *(ushort *)(uVar61 + 0x12);
  memset((void *)(lVar62 + lVar56 * 2),0,
         (long)(int)((uint)*(byte *)(uVar61 + 0xc) + (uint)uVar23) * 2);
  pauVar51 = (undefined1 (*) [16])(pcVar10 + uVar7);
  bVar5 = *(byte *)(uVar61 + 0xc);
  if (bVar5 != 0) {
    uVar7 = *(ushort *)(uVar61 + 0x1c);
    if (uVar23 < uVar7) {
      uVar38 = 0x11ef9;
      goto LAB_00458f2d;
    }
    if (uVar7 != 0) {
      uVar49 = (uint)uVar7;
      if (uVar7 - 1 < 7) {
        uVar63 = 0;
        pauVar54 = pauVar51;
        uVar53 = uVar48;
LAB_00458984:
        lVar56 = 0;
        do {
          *(char **)(local_240 + (long)(int)uVar53 * 8 + lVar56 * 8) =
               pcVar10 + ((*(ushort *)(*pauVar54 + lVar56 * 2) << 8 |
                          *(ushort *)(*pauVar54 + lVar56 * 2) >> 8) & uVar6);
          lVar56 = lVar56 + 1;
        } while ((int)(uVar63 + (int)lVar56) < (int)uVar49);
      }
      else {
        puVar44 = (undefined8 *)(local_240 + lVar56 * 8);
        auVar68._0_4_ = CONCAT22(uVar6,uVar6);
        auVar68._4_4_ = auVar68._0_4_;
        auVar68._8_4_ = auVar68._0_4_;
        auVar68._12_4_ = auVar68._0_4_;
        puVar33 = puVar44;
        pauVar54 = pauVar51;
        do {
          auVar69 = *pauVar54;
          puVar34 = puVar33 + 8;
          pauVar54 = pauVar54 + 1;
          auVar71 = psllw(auVar69,8);
          auVar70._0_2_ = auVar69._0_2_ >> 8;
          auVar70._2_2_ = auVar69._2_2_ >> 8;
          auVar70._4_2_ = auVar69._4_2_ >> 8;
          auVar70._6_2_ = auVar69._6_2_ >> 8;
          auVar70._8_2_ = auVar69._8_2_ >> 8;
          auVar70._10_2_ = auVar69._10_2_ >> 8;
          auVar70._12_2_ = auVar69._12_2_ >> 8;
          auVar70._14_2_ = auVar69._14_2_ >> 8;
          auVar69 = (auVar70 | auVar71) & auVar68;
          auVar12._10_2_ = 0;
          auVar12._0_10_ = auVar69._0_10_;
          auVar12._12_2_ = auVar69._6_2_;
          auVar14._8_2_ = auVar69._4_2_;
          auVar14._0_8_ = auVar69._0_8_;
          auVar14._10_4_ = auVar12._10_4_;
          uVar15 = auVar14._8_6_;
          auVar21._6_8_ = 0;
          auVar21._0_6_ = uVar15;
          auVar17._4_2_ = auVar69._2_2_;
          auVar17._0_4_ = auVar69._0_4_;
          auVar17._6_8_ = SUB148(auVar21 << 0x40,6);
          auVar19._4_10_ = auVar17._4_10_;
          auVar19._0_4_ = auVar69._0_4_ & 0xffff;
          puVar33[2] = pcVar10 + ((ulong)uVar15 & 0xffffffff);
          puVar33[3] = pcVar10 + (uVar15 >> 0x20);
          *puVar33 = pcVar10 + (auVar19._0_8_ & 0xffffffff);
          puVar33[1] = pcVar10 + auVar17._4_4_;
          puVar33[6] = pcVar10 + auVar69._12_2_;
          puVar33[7] = pcVar10 + auVar69._14_2_;
          puVar33[4] = pcVar10 + ((ulong)CONCAT24(auVar69._10_2_,(uint)auVar69._8_2_) & 0xffffffff);
          puVar33[5] = pcVar10 + auVar69._10_2_;
          puVar33 = puVar34;
        } while (puVar34 != puVar44 + (ulong)(uVar7 >> 3) * 8);
        if ((uVar7 & 7) != 0) {
          uVar63 = uVar49 & 0xfffffff8;
          pauVar54 = (undefined1 (*) [16])(*pauVar51 + (ulong)uVar63 * 2);
          uVar53 = uVar48 + uVar63;
          goto LAB_00458984;
        }
      }
      uVar48 = uVar48 + uVar49;
      pauVar51 = (undefined1 (*) [16])(*pauVar51 + (ulong)(uVar7 - 1) * 2 + 2);
      lVar56 = (long)(int)uVar48;
    }
    lVar59 = 0;
    do {
      *(undefined8 *)(local_240 + lVar56 * 8 + lVar59 * 8) =
           *(undefined8 *)(uVar61 + 0x28 + lVar59 * 8);
      lVar59 = lVar59 + 1;
    } while ((int)lVar59 < (int)(uint)bVar5);
    uVar48 = uVar48 + bVar5;
    local_b8[0] = uVar48;
  }
  pauVar54 = (undefined1 (*) [16])
             (pcVar10 +
             (long)(int)((uint)*(ushort *)(uVar61 + 0x18) * 2) + (ulong)*(ushort *)(uVar61 + 0x12));
  if (pauVar51 < pauVar54) {
    puVar32 = (undefined1 *)((long)pauVar54 + (-1 - (long)pauVar51));
    uVar57 = (ulong)puVar32 >> 1;
    if (puVar32 < (undefined1 *)0xe) {
      uVar49 = uVar48;
LAB_0045882d:
      puVar44 = (undefined8 *)(local_240 + (long)(int)uVar49 * 8);
      do {
        puVar32 = *pauVar51;
        pauVar51 = (undefined1 (*) [16])(*pauVar51 + 2);
        *puVar44 = pcVar10 + ((*(ushort *)puVar32 << 8 | *(ushort *)puVar32 >> 8) & uVar6);
        puVar44 = puVar44 + 1;
      } while (pauVar51 < pauVar54);
    }
    else {
      uVar1 = uVar57 + 1;
      auVar69._0_4_ = CONCAT22(uVar6,uVar6);
      puVar44 = (undefined8 *)(local_240 + (long)(int)uVar48 * 8);
      auVar69._4_4_ = auVar69._0_4_;
      auVar69._8_4_ = auVar69._0_4_;
      auVar69._12_4_ = auVar69._0_4_;
      puVar33 = puVar44;
      pauVar43 = pauVar51;
      do {
        auVar68 = *pauVar43;
        puVar34 = puVar33 + 8;
        pauVar43 = pauVar43 + 1;
        auVar70 = psllw(auVar68,8);
        auVar71._0_2_ = auVar68._0_2_ >> 8;
        auVar71._2_2_ = auVar68._2_2_ >> 8;
        auVar71._4_2_ = auVar68._4_2_ >> 8;
        auVar71._6_2_ = auVar68._6_2_ >> 8;
        auVar71._8_2_ = auVar68._8_2_ >> 8;
        auVar71._10_2_ = auVar68._10_2_ >> 8;
        auVar71._12_2_ = auVar68._12_2_ >> 8;
        auVar71._14_2_ = auVar68._14_2_ >> 8;
        auVar68 = (auVar71 | auVar70) & auVar69;
        auVar11._10_2_ = 0;
        auVar11._0_10_ = auVar68._0_10_;
        auVar11._12_2_ = auVar68._6_2_;
        auVar13._8_2_ = auVar68._4_2_;
        auVar13._0_8_ = auVar68._0_8_;
        auVar13._10_4_ = auVar11._10_4_;
        uVar15 = auVar13._8_6_;
        auVar20._6_8_ = 0;
        auVar20._0_6_ = uVar15;
        auVar16._4_2_ = auVar68._2_2_;
        auVar16._0_4_ = auVar68._0_4_;
        auVar16._6_8_ = SUB148(auVar20 << 0x40,6);
        auVar18._4_10_ = auVar16._4_10_;
        auVar18._0_4_ = auVar68._0_4_ & 0xffff;
        puVar33[2] = pcVar10 + ((ulong)uVar15 & 0xffffffff);
        puVar33[3] = pcVar10 + (uVar15 >> 0x20);
        *puVar33 = pcVar10 + (auVar18._0_8_ & 0xffffffff);
        puVar33[1] = pcVar10 + auVar16._4_4_;
        puVar33[6] = pcVar10 + auVar68._12_2_;
        puVar33[7] = pcVar10 + auVar68._14_2_;
        puVar33[4] = pcVar10 + ((ulong)CONCAT24(auVar68._10_2_,(uint)auVar68._8_2_) & 0xffffffff);
        puVar33[5] = pcVar10 + auVar68._10_2_;
        puVar33 = puVar34;
      } while (puVar44 + (uVar1 & 0xfffffffffffffff8) != puVar34);
      if ((uVar1 & 7) != 0) {
        pauVar51 = (undefined1 (*) [16])(*pauVar51 + (uVar1 & 0xfffffffffffffff8) * 2);
        uVar49 = uVar48 + (int)(uVar1 & 0xfffffffffffffff8);
        goto LAB_0045882d;
      }
    }
    uVar48 = uVar48 + 1 + (int)uVar57;
    local_b8[0] = uVar48;
  }
  local_188[lVar64] = uVar48;
  if (((int)lVar64 < (int)uVar25) && (bVar67)) {
    lVar56 = (long)iVar27;
    uVar49 = local_168[lVar64];
    pvVar47 = (void *)local_1b8[lVar64];
    puVar2 = (ushort *)(lVar62 + (long)(int)uVar48 * 2);
    *puVar2 = (ushort)uVar49;
    uVar49 = uVar49 & 0xffff;
    iVar27 = iVar27 + uVar49;
    pvVar47 = memcpy((void *)(lVar56 + lVar50),pvVar47,(ulong)uVar49);
    puVar55 = (undefined4 *)((long)pvVar47 + (ulong)bVar4 * 4);
    *(undefined4 **)(local_240 + (long)(int)uVar48 * 8) = puVar55;
    uVar23 = *puVar2 + uVar22 * -4;
    *puVar2 = uVar23;
    if (*(char *)(uVar61 + 8) == '\0') {
      *puVar55 = *(undefined4 *)(*(long *)(uVar61 + 0x50) + 8);
    }
    else {
      puVar32 = (undefined1 *)(iVar27 + lVar50);
      if (uVar23 < 4) {
        do {
          *puVar32 = 0;
          uVar23 = *puVar2;
          iVar27 = iVar27 + 1;
          puVar32 = puVar32 + 1;
          *puVar2 = uVar23 + 1;
        } while ((ushort)(uVar23 + 1) < 4);
      }
    }
    local_b8[0] = uVar48 + 1;
    if (lVar64 == lVar37) goto LAB_00458ab4;
LAB_00458897:
    lVar64 = lVar64 + 1;
    goto LAB_004586b0;
  }
  if (lVar64 != lVar37) goto LAB_00458897;
LAB_00458ab4:
  lVar50 = 0;
  iVar41 = uVar25 + 1;
  iVar66 = *(int *)(lVar36 + 0x38) + -0xc + (uint)bVar4 * 4;
  iVar27 = 0;
  puVar60 = local_168;
  while( true ) {
    uVar48 = local_188[lVar50];
    uVar61 = local_108[lVar50];
    local_68[iVar27] = uVar48;
    auStack_98[iVar27] = *(undefined8 *)(uVar61 + 0x58);
    iVar31 = iVar27;
    iVar42 = 1;
    if (iVar27 != 0) {
      iVar31 = iVar27 + -1;
      if (uVar48 == local_68[iVar31]) {
        iVar42 = iVar27;
      }
      else {
        iVar31 = iVar27;
        iVar42 = iVar27 + 1;
      }
    }
    iVar27 = iVar42;
    if (uVar26 == 0) {
      auStack_98[iVar27] = *(undefined8 *)(param_1 + 0x58);
      local_68[iVar27] = uVar48 + 1;
      iVar27 = iVar31 + 2;
    }
    *puVar60 = iVar66 - *(int *)(uVar61 + 0x14);
    if (*(char *)(uVar61 + 0xc) != '\0') {
      lVar64 = 0;
      do {
        lVar56 = lVar64 * 8;
        lVar64 = lVar64 + 1;
        uVar23 = (**(code **)(uVar61 + 0x78))(uVar61,*(undefined8 *)(uVar61 + 0x28 + lVar56));
        *puVar60 = *puVar60 + uVar23 + 2;
      } while ((int)lVar64 < (int)(uint)*(byte *)(uVar61 + 0xc));
    }
    puVar60 = puVar60 + 1;
    local_1a8[lVar50] = uVar48;
    if (lVar50 == lVar37) break;
    lVar50 = lVar50 + 1;
  }
  iVar42 = 1;
  iVar27 = 2;
  puVar60 = local_168;
  puVar46 = local_1a8;
  iVar31 = iVar41;
LAB_00458ce3:
  if (iVar66 < (int)*puVar60) {
    do {
      while( true ) {
        if (iVar31 <= iVar42) {
          if (iVar27 == 6) {
            uVar38 = 0x11f5e;
            goto LAB_00458f2d;
          }
          puVar60[1] = 0;
          puVar46[1] = local_b8[0];
          iVar31 = iVar27;
        }
        uVar25 = *puVar46;
        uVar48 = uVar25 - 1;
        uVar23 = *(ushort *)(lVar62 + (long)(int)uVar48 * 2);
        if (uVar23 == 0) {
          uVar23 = computeCellSize(local_b8,uVar48);
        }
        iVar28 = uVar23 + 2;
        uVar49 = *puVar60 - iVar28;
        *puVar60 = uVar49;
        if ((uVar26 != 0) || (iVar28 = 0, (int)local_b8[0] <= (int)uVar25)) break;
        uVar23 = *(ushort *)(lVar62 + 2 + (long)(int)uVar48 * 2);
        if (uVar23 == 0) {
          uVar23 = computeCellSize(local_b8,uVar25);
        }
        *puVar46 = uVar48;
        puVar60[1] = puVar60[1] + uVar23 + 2;
        if ((int)uVar49 <= iVar66) goto LAB_00458de2;
      }
      puVar60[1] = puVar60[1] + iVar28;
      *puVar46 = uVar48;
    } while (iVar66 < (int)uVar49);
  }
  else {
    uVar48 = *puVar46;
  }
LAB_00458de2:
  uVar25 = local_b8[0];
  iVar28 = iVar27 + -2;
  if ((int)uVar48 < (int)local_b8[0]) {
    lVar50 = (long)(int)uVar48;
LAB_00458e10:
    do {
      uVar23 = *(ushort *)(lVar62 + lVar50 * 2);
      uVar48 = (uint)lVar50;
      if (uVar23 == 0) {
        uVar23 = computeCellSize(local_b8);
      }
      iVar29 = uVar23 + 2;
      if (iVar66 < (int)(*puVar60 + iVar29)) break;
      uVar48 = uVar48 + 1;
      *puVar60 = *puVar60 + iVar29;
      *puVar46 = uVar48;
      if (uVar26 == 0) {
        if ((int)uVar25 <= (int)uVar48) {
          lVar50 = lVar50 + 1;
          if ((int)uVar25 <= (int)lVar50) goto LAB_00458fcc;
          goto LAB_00458e10;
        }
        uVar23 = *(ushort *)(lVar62 + 2 + lVar50 * 2);
        if (uVar23 == 0) {
          uVar23 = computeCellSize(local_b8);
        }
        iVar29 = uVar23 + 2;
      }
      lVar50 = lVar50 + 1;
      puVar60[1] = puVar60[1] - iVar29;
    } while ((int)lVar50 < (int)uVar25);
    if ((int)uVar25 <= (int)uVar48) goto LAB_00458fcc;
    uVar49 = 0;
    if (iVar28 != 0) {
      uVar49 = puVar46[-1];
    }
    if ((int)uVar48 <= (int)uVar49) {
      uVar38 = 0x11f7f;
      goto LAB_00458f2d;
    }
    iVar42 = iVar42 + 1;
    puVar60 = puVar60 + 1;
    puVar46 = puVar46 + 1;
    if (iVar31 <= iVar27 + -1) {
      iVar28 = iVar31 + -1;
      goto LAB_00458fd7;
    }
    iVar27 = iVar27 + 1;
    goto LAB_00458ce3;
  }
LAB_00458fcc:
  iVar31 = iVar27 + -1;
LAB_00458fd7:
  lVar64 = (long)iVar28;
  lVar50 = (long)(iVar28 + -1);
  puVar60 = local_168 + lVar50;
  puVar46 = local_1a8 + lVar50;
LAB_0045902e:
  iVar27 = (int)lVar64;
  if (iVar27 != 0) {
    uVar49 = *puVar46;
    uVar63 = *puVar60;
    uVar48 = local_168[lVar64];
    if (*(short *)(lVar62 + (long)(int)(uVar49 - uVar26) * 2) == 0) {
      computeCellSize(local_b8);
    }
    lVar56 = lVar62 + (long)(int)uVar49 * 2;
    lVar59 = (long)(int)(uVar49 - uVar26) - (long)(int)uVar49;
    uVar49 = uVar49 - 1;
    do {
      if (*(short *)(lVar56 + -2) == 0) {
        computeCellSize(local_b8,uVar49);
      }
      if (uVar48 != 0) {
        if (param_5 == 0) {
          uVar23 = *(ushort *)(lVar56 + -2);
          uVar53 = (uint)*(ushort *)(lVar56 + lVar59 * 2);
          if ((int)(uVar53 + 1 + uVar48) <
              (int)(uVar63 - ((uint)uVar23 + (uint)(iVar27 != iVar28) * 2))) goto LAB_004590d1;
        }
        uVar49 = *puVar46;
        local_168[lVar64] = uVar48;
        *puVar60 = uVar63;
        uVar48 = 0;
        if (iVar27 != 1) goto LAB_00459166;
        goto LAB_00459172;
      }
      uVar53 = (uint)*(ushort *)(lVar56 + lVar59 * 2);
      uVar23 = *(ushort *)(lVar56 + -2);
LAB_004590d1:
      *puVar46 = uVar49;
      uVar48 = uVar53 + 2 + uVar48;
      lVar56 = lVar56 + -2;
      uVar63 = uVar63 - (uVar23 + 2);
      if ((int)(uVar49 - 1) < 0) goto LAB_004591a0;
      uVar49 = uVar49 - 1;
    } while( true );
  }
  bVar5 = **(byte **)(uVar35 + 0x50);
  lVar50 = 0;
  do {
    local_2e8._0_4_ = (int)lVar50;
    if ((int)local_2e8 < iVar41) {
      uVar35 = local_108[lVar50];
      local_108[lVar50] = 0;
      uVar38 = *(undefined8 *)(uVar35 + 0x70);
      local_108[lVar50 + 4] = uVar35;
      local_1f0 = sqlite3PagerWrite(uVar38);
      if ((param_2 - iVar30 == (int)local_2e8) + 1 ==
          (int)*(short *)(*(long *)(uVar35 + 0x70) + 0x36)) {
        if (local_1f0 == 0) goto LAB_0045929f;
LAB_0045938f:
        iVar27 = (int)local_2e8 + 1;
        uVar26 = local_1f0;
      }
      else {
        iVar27 = (int)local_2e8 + 1;
        uVar26 = local_1f0;
        if (local_1f0 == 0) {
          sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11fca,
                      "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
          uVar26 = 0xb;
        }
      }
      goto LAB_00458f51;
    }
    uVar48 = 1;
    if (param_5 == 0) {
      uVar48 = local_1ec;
    }
    local_1f0 = allocateBtreePage(lVar36,local_1e8,&local_1ec,uVar48,0);
    uVar35 = local_1e8[0];
    if (local_1f0 != 0) {
      iVar27 = (int)local_2e8;
      uVar26 = local_1f0;
      goto LAB_00458f51;
    }
    zeroPage(local_1e8[0],bVar5);
    local_108[lVar50 + 4] = uVar35;
    local_188[lVar50] = uVar25;
    if ((*(char *)(lVar36 + 0x21) != '\0') &&
       (ptrmapPut(lVar36,*(undefined4 *)(uVar35 + 4),5,*(undefined4 *)(param_1 + 4)), local_1f0 != 0
       )) goto LAB_0045938f;
LAB_0045929f:
    iVar27 = (int)local_2e8 + 1;
    puVar58 = local_108 + 4;
    lVar50 = lVar50 + 1;
  } while (iVar27 < iVar31);
  lVar50 = (long)iVar27;
  puVar46 = local_148;
  lVar64 = 0;
  do {
    uVar48 = *(uint *)(puVar58[lVar64] + 4);
    uVar8 = *(undefined2 *)(*(long *)(puVar58[lVar64] + 0x70) + 0x34);
    *puVar46 = uVar48;
    local_128[lVar64] = uVar48;
    local_1c2[lVar64] = uVar8;
    if (lVar64 != 0) {
      puVar39 = local_148;
      do {
        if (uVar48 == *puVar39) {
          uVar38 = 0x11ff8;
          goto LAB_0045942a;
        }
        puVar39 = puVar39 + 1;
      } while (puVar39 != puVar46);
    }
    lVar64 = lVar64 + 1;
    puVar46 = puVar46 + 1;
  } while (lVar64 != lVar50);
  lVar64 = 0;
  do {
    uVar48 = local_128[0];
    puVar45 = local_108;
    if (iVar27 == 1) {
      local_128[0] = 0xffffffff;
      if ((int)lVar64 != 0) {
        lVar56 = 0;
        goto LAB_004594e2;
      }
      uVar48 = *(uint *)(local_108[4] + 4);
      *local_260 = uVar48 >> 0x18 | (uVar48 & 0xff0000) >> 8 | (uVar48 & 0xff00) << 8 |
                   uVar48 << 0x18;
      local_2e8._0_4_ = 0;
      if (((bVar5 & 8) == 0) && (iVar41 != 1)) {
        uVar35 = local_108[4];
        goto LAB_00459557;
      }
      goto LAB_00459571;
    }
    while( true ) {
      lVar56 = 0;
      lVar59 = 1;
      iVar31 = 0;
      do {
        if (local_128[lVar59] < local_128[lVar56]) {
          iVar31 = (int)lVar59;
        }
        if (local_128[lVar59] < local_128[lVar56]) {
          lVar56 = (long)iVar31;
        }
        lVar59 = lVar59 + 1;
      } while ((int)lVar59 < iVar27);
      uVar48 = local_128[lVar56];
      local_128[lVar56] = 0xffffffff;
      if ((int)lVar64 != iVar31) break;
      lVar64 = lVar64 + 1;
      if (lVar64 == lVar50) goto LAB_00459517;
    }
    if ((int)lVar64 < iVar31) {
      iVar42 = *(int *)(lVar36 + 0x40);
      lVar59 = *(long *)(local_108[lVar56 + 4] + 0x70);
      *(undefined2 *)(lVar59 + 0x34) = 0;
      sqlite3PcacheMove(lVar59,iVar31 + 1 + iVar42);
    }
LAB_004594e2:
    uVar35 = puVar58[lVar64];
    lVar64 = lVar64 + 1;
    *(undefined2 *)(*(long *)(uVar35 + 0x70) + 0x34) = local_1c2[lVar56];
    sqlite3PcacheMove();
    *(uint *)(uVar35 + 4) = uVar48;
  } while (lVar64 != lVar50);
LAB_00459517:
  uVar35 = local_108[(long)(int)local_2e8 + 4];
  uVar48 = *(uint *)(uVar35 + 4);
  *local_260 = uVar48 >> 0x18 | (uVar48 & 0xff0000) >> 8 | (uVar48 & 0xff00) << 8 | uVar48 << 0x18;
  if (((bVar5 & 8) == 0) && (iVar27 != iVar41)) {
    if (iVar41 < iVar27) {
      puVar45 = puVar58;
    }
LAB_00459557:
    *(undefined4 *)(*(long *)(uVar35 + 0x50) + 8) =
         *(undefined4 *)(*(long *)(puVar45[lVar37] + 0x50) + 8);
  }
LAB_00459571:
  if ((*(char *)(lVar36 + 0x21) != '\0') && (0 < (int)uVar25)) {
    lVar64 = 0;
    uVar57 = 0;
    iVar42 = 0;
    iVar31 = 0;
    local_288 = (uint *)(ulong)((uint)*(byte *)(local_108[4] + 0xc) +
                               (uint)*(ushort *)(local_108[4] + 0x18));
    uVar35 = local_108[4];
    uVar61 = local_108[4];
    do {
      uVar48 = (uint)uVar57;
      puVar60 = (uint *)(uVar57 & 0xffffffff);
      if (uVar48 == (uint)local_288) {
        lVar59 = 0;
        iVar42 = iVar42 + 1;
        lVar56 = (long)iVar42;
        while( true ) {
          if (iVar42 < iVar27) {
            uVar35 = *(ulong *)((long)puVar58 + lVar59 + lVar56 * 8);
          }
          else {
            uVar35 = *(ulong *)((long)local_108 + lVar59 + lVar56 * 8);
          }
          lVar59 = lVar59 + 8;
          local_268 = (uint)bVar67;
          uVar49 = (int)local_288 +
                   (uint)*(ushort *)(uVar35 + 0x18) + (uint)*(byte *)(uVar35 + 0xc) + local_268;
          if (uVar49 != uVar48) break;
          iVar42 = iVar42 + 1;
          local_288 = puVar60;
        }
        local_288 = (uint *)(ulong)uVar49;
      }
      if (local_1a8[lVar64] == uVar48) {
        iVar31 = iVar31 + 1;
        lVar64 = (long)iVar31;
        uVar61 = local_108[lVar64 + 4];
        if (uVar26 != 0) goto LAB_0045969d;
      }
      else {
LAB_0045969d:
        puVar46 = *(uint **)(local_240 + uVar57 * 8);
        if ((((iVar27 <= iVar42) || (*(uint *)(uVar61 + 4) != local_148[iVar42])) ||
            (puVar46 < *(uint **)(uVar35 + 0x50))) || (*(uint **)(uVar35 + 0x58) <= puVar46)) {
          if (uVar22 == 0) {
            uVar48 = *puVar46;
            ptrmapPut(lVar36,uVar48 >> 0x18 | (uVar48 & 0xff0000) >> 8 | (uVar48 & 0xff00) << 8 |
                             uVar48 << 0x18,5,*(undefined4 *)(uVar61 + 4),&local_1f0);
          }
          puVar60 = (uint *)(uVar57 & 0xffffffff);
          uVar23 = *(ushort *)(lVar62 + uVar57 * 2);
          if (uVar23 == 0) {
            uVar23 = computeCellSize(local_b8);
          }
          if (*(ushort *)(uVar61 + 0x10) < uVar23) {
            ptrmapPutOvflPtr(uVar61,uVar35,puVar46,&local_1f0);
          }
          if (local_1f0 != 0) {
            uVar26 = local_1f0;
            goto LAB_00458f51;
          }
        }
      }
      uVar57 = uVar57 + 1;
    } while (uVar57 != (long)(int)uVar25);
  }
  if ((int)local_2e8 != 0) {
    lVar64 = 0;
    iVar31 = 0;
    while( true ) {
      uVar35 = puVar58[lVar64];
      lVar56 = (long)(int)local_1a8[lVar64];
      puVar52 = *(undefined4 **)(local_240 + lVar56 * 8);
      uVar23 = *(ushort *)(lVar62 + lVar56 * 2);
      uVar48 = (uint)uVar23 + (uint)bVar4 * 4;
      puVar55 = (undefined4 *)(param_3 + iVar31);
      if (*(char *)(uVar35 + 8) == '\0') {
        *(undefined4 *)(*(long *)(uVar35 + 0x50) + 8) = *puVar52;
      }
      else if (uVar26 == 0) {
        puVar52 = puVar52 + -1;
        if (uVar23 == 4) {
          uVar23 = (**(code **)(param_1 + 0x78))(param_1,puVar52);
          uVar48 = (uint)uVar23;
        }
      }
      else {
        (**(code **)(uVar35 + 0x80))(uVar35,*(undefined8 *)(local_240 + -8 + lVar56 * 8),local_1e8);
        if (local_1e8[0] < 0x80) {
          *(byte *)(puVar55 + 1) = (byte)local_1e8[0];
          iVar42 = 1;
        }
        else if (local_1e8[0] < 0x4000) {
          *(byte *)((long)puVar55 + 5) = (byte)local_1e8[0] & 0x7f;
          *(byte *)(puVar55 + 1) = (byte)(local_1e8[0] >> 7) | 0x80;
          iVar42 = 2;
        }
        else {
          iVar42 = putVarint64(puVar55 + 1);
        }
        uVar48 = iVar42 + 4;
        puVar52 = puVar55;
        puVar55 = (undefined4 *)0x0;
      }
      iVar42 = (int)lVar64;
      if (iVar42 < (int)local_68[0]) {
        iVar28 = 0;
      }
      else {
        iVar28 = 0;
        puVar46 = local_b8;
        do {
          iVar28 = iVar28 + 1;
          puVar39 = puVar46 + 0x15;
          puVar46 = puVar46 + 1;
        } while ((int)*puVar39 <= iVar42);
      }
      if ((puVar52 <= (undefined4 *)auStack_98[iVar28]) &&
         ((undefined4 *)auStack_98[iVar28] < (undefined4 *)((long)(int)uVar48 + (long)puVar52)))
      break;
      insertCell(param_1,iVar30 + iVar42,puVar52,uVar48,puVar55,*(undefined4 *)(uVar35 + 4),
                 &local_1f0);
      if (local_1f0 != 0) {
        uVar26 = local_1f0;
        goto LAB_00458f51;
      }
      iVar31 = iVar31 + uVar48;
      lVar64 = lVar64 + 1;
      if ((int)local_2e8 <= (int)lVar64) goto LAB_004598a1;
    }
    uVar38 = 0x12095;
LAB_0045942a:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar38,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    goto LAB_00458f4b;
  }
LAB_004598a1:
  iVar30 = 1 - iVar27;
LAB_004598ca:
  while( true ) {
    iVar31 = -iVar30;
    if (-iVar30 < 0) {
      iVar31 = iVar30;
    }
    lVar64 = (long)iVar31;
    if (*(char *)((long)&local_45 + lVar64) == '\0') break;
LAB_00459b37:
    iVar30 = iVar30 + 1;
    if (iVar27 == iVar30) {
      if (((param_4 == 0) || (*(short *)(param_1 + 0x18) != 0)) ||
         (*(int *)(local_108[4] + 0x14) < (int)(uint)*(byte *)(param_1 + 9))) {
        if ((*(char *)(lVar36 + 0x21) != '\0') && (uVar22 == 0)) {
          lVar62 = 0;
          do {
            puVar45 = puVar58 + lVar62;
            lVar62 = lVar62 + 1;
            uVar26 = *(uint *)(*(long *)(*puVar45 + 0x50) + 8);
            ptrmapPut(lVar36,uVar26 >> 0x18 | (uVar26 & 0xff0000) >> 8 | (uVar26 & 0xff00) << 8 |
                             uVar26 << 0x18,5,*(undefined4 *)(*puVar45 + 4),&local_1f0);
          } while ((int)lVar62 < iVar30);
        }
      }
      else {
        local_1f0 = defragmentPage(local_108[4],0xffffffff);
        if ((local_1f0 == 0) &&
           (copyNodeContent_part_0(local_108[4],param_1,&local_1f0), local_1f0 == 0)) {
          local_1f0 = freePage2(*(undefined8 *)(local_108[4] + 0x48),local_108[4],
                                *(undefined4 *)(local_108[4] + 4));
        }
      }
      uVar26 = local_1f0;
      for (; (int)lVar50 < iVar41; lVar50 = lVar50 + 1) {
        if (uVar26 == 0) {
          uVar35 = local_108[lVar50];
          local_1f0 = freePage2(*(undefined8 *)(uVar35 + 0x48),uVar35,*(undefined4 *)(uVar35 + 4));
          uVar26 = local_1f0;
        }
      }
      iVar27 = iVar30;
LAB_00459cbf:
      local_240 = local_a8;
      if (local_a8 != 0) goto LAB_00458f51;
      goto LAB_00458334;
    }
  }
  iVar42 = iVar31 + -1;
  if (iVar30 < 0) {
    if ((int)local_188[iVar42] < (int)local_1a8[iVar42]) {
      iVar30 = iVar30 + 1;
      goto LAB_004598ca;
    }
LAB_00459d0e:
    if (iVar31 < iVar41) {
      uVar26 = (uint)bVar67 + local_188[iVar42];
    }
    else {
      uVar26 = uVar25;
    }
    iVar42 = (uint)bVar67 + local_1a8[iVar42];
    uVar35 = local_108[lVar64 + 4];
    uVar48 = local_1a8[lVar64];
    local_2b8 = *(long *)(uVar35 + 0x50);
    uVar23 = *(ushort *)(uVar35 + 0x18);
    uVar63 = (uint)uVar23;
    uVar49 = uVar48 - iVar42;
    local_2a0 = (ulong)*(byte *)(uVar35 + 9);
    local_2e8 = (long)(int)(uVar49 * 2) + *(long *)(uVar35 + 0x60);
    iVar31 = (uint)*(byte *)(uVar35 + 0xc) + uVar26 + uVar23;
    if ((int)uVar26 < iVar42) {
      iVar28 = pageFreeArray(uVar35,uVar26,iVar42 - uVar26,local_b8);
      if ((int)(uint)uVar23 < iVar28) {
        uVar38 = 0x11cc9;
        goto LAB_0045942a;
      }
      memmove(*(void **)(uVar35 + 0x60),
              (void *)((long)(iVar28 * 2) + (long)*(void **)(uVar35 + 0x60)),
              (long)(int)((uint)uVar23 * 2));
      uVar63 = (uint)uVar23 - iVar28;
    }
  }
  else {
    if (iVar30 != 0) goto LAB_00459d0e;
    uVar26 = 0;
    iVar42 = 0;
    local_2b8 = *(long *)(local_108[4] + 0x50);
    uVar63 = (uint)*(ushort *)(local_108[4] + 0x18);
    local_2a0 = (ulong)*(byte *)(local_108[4] + 9);
    local_2e8 = (long)(int)(local_1a8[0] * 2) + *(long *)(local_108[4] + 0x60);
    iVar31 = (uint)*(byte *)(local_108[4] + 0xc) + (uint)*(ushort *)(local_108[4] + 0x18);
    uVar35 = local_108[4];
    uVar49 = local_1a8[0];
    uVar48 = local_1a8[0];
  }
  if ((int)uVar48 < iVar31) {
    iVar31 = pageFreeArray(uVar35,uVar48,iVar31 - uVar48,local_b8);
    uVar63 = uVar63 - iVar31;
  }
  puVar32 = (undefined1 *)(local_2b8 + 5 + local_2a0);
  pbVar3 = (byte *)(local_2b8 + 6 + local_2a0);
  bVar4 = *pbVar3;
  puVar46 = (uint *)(ulong)bVar4;
  local_1e8[0] = local_2b8 + 1 + (ulong)(CONCAT11(*puVar32,bVar4) - 1 & 0xffff);
  if ((local_2e8 <= local_1e8[0]) && (local_1e8[0] <= *(ulong *)(uVar35 + 0x58))) {
    if (iVar42 < (int)uVar26) {
      pvVar47 = *(void **)(uVar35 + 0x60);
      uVar48 = uVar26 - iVar42;
      if ((int)uVar49 < (int)(uVar26 - iVar42)) {
        uVar48 = uVar49;
      }
      memmove((void *)((long)(int)(uVar48 * 2) + (long)pvVar47),pvVar47,(long)(int)(uVar63 * 2));
      puVar46 = puVar60;
      iVar31 = pageInsertArray(uVar35,local_2e8,local_1e8,pvVar47,iVar42,uVar48,local_b8,puVar60);
      if (iVar31 != 0) goto LAB_00459c21;
      uVar63 = uVar63 + uVar48;
    }
    local_2d8 = (long *)0x0;
    if (*(char *)(uVar35 + 0xc) != '\0') {
      do {
        iVar28 = *(ushort *)(uVar35 + 0x1c + (long)local_2d8 * 2) + uVar26;
        iVar31 = iVar28 - iVar42;
        if ((-1 < iVar31) && (iVar31 < (int)uVar49)) {
          pvVar47 = (void *)((long)(iVar31 * 2) + *(long *)(uVar35 + 0x60));
          if (iVar31 < (int)uVar63) {
            memmove((void *)((long)pvVar47 + 2),pvVar47,(long)(int)((uVar63 - iVar31) * 2));
          }
          if (*(short *)(lVar62 + (long)iVar28 * 2) == 0) {
            computeCellSize(local_b8,iVar28);
          }
          iVar31 = pageInsertArray(uVar35,local_2e8,local_1e8,pvVar47,iVar28,1,local_b8);
          if (iVar31 != 0) goto LAB_00459c21;
          uVar63 = uVar63 + 1;
          puVar46 = extraout_RDX;
        }
        local_2d8 = (long *)((long)local_2d8 + 1);
      } while ((int)local_2d8 < (int)(uint)*(byte *)(uVar35 + 0xc));
    }
    iVar31 = pageInsertArray(uVar35,local_2e8,local_1e8,
                             (long)(int)(uVar63 * 2) + *(long *)(uVar35 + 0x60),iVar42 + uVar63,
                             uVar49 - uVar63,local_b8,puVar46);
    if (iVar31 != 0) goto LAB_00459c21;
    *(short *)(uVar35 + 0x18) = (short)uVar49;
    *(undefined1 *)(uVar35 + 0xc) = 0;
    *(char *)(local_2b8 + 3 + local_2a0) = (char)(uVar49 >> 8);
    *(char *)(local_2b8 + 4 + local_2a0) = (char)*(undefined2 *)(uVar35 + 0x18);
    *puVar32 = (char)(local_1e8[0] - local_2b8 >> 8);
    *pbVar3 = (byte)(local_1e8[0] - local_2b8);
    local_1f0 = 0;
LAB_00459b18:
    uVar26 = local_168[lVar64];
    *(undefined1 *)((long)&local_45 + lVar64) = 1;
    *(uint *)(uVar35 + 0x14) = iVar66 - uVar26;
    goto LAB_00459b37;
  }
LAB_00459c21:
  if (0 < (int)uVar49) {
    lVar40 = (long)iVar42;
    lVar56 = lVar40 * 8;
    psVar65 = (short *)(lVar40 * 2 + local_a0);
    lVar59 = local_a0 + 2;
    do {
      if (*psVar65 == 0) {
        sVar24 = (**(code **)(local_b0 + 0x78))(local_b0,*(undefined8 *)(local_a8 + lVar56));
        *psVar65 = sVar24;
      }
      psVar65 = psVar65 + 1;
      lVar56 = lVar56 + 8;
    } while ((short *)(lVar59 + ((ulong)(uVar49 - 1) + lVar40) * 2) != psVar65);
  }
  local_1f0 = rebuildPage(local_b8,iVar42,uVar49,uVar35);
  if (local_1f0 == 0) goto LAB_00459b18;
  uVar26 = 0xb;
  goto LAB_00459cbf;
LAB_00458f15:
  uVar38 = 0x11ee1;
  goto LAB_00458f2d;
LAB_004591a0:
  local_168[lVar64] = uVar48;
  *puVar60 = uVar63;
  if (iVar27 == 1) goto LAB_00459186;
LAB_00459166:
  uVar48 = puVar46[(iVar28 + -2) - lVar50];
LAB_00459172:
  lVar64 = lVar64 + -1;
  puVar60 = puVar60 + -1;
  puVar46 = puVar46 + -1;
  if ((int)uVar49 <= (int)uVar48) goto LAB_00459186;
  goto LAB_0045902e;
LAB_00459186:
  uVar38 = 0x11fa9;
LAB_00458f2d:
  local_2e8._0_4_ = 0;
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar38,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  iVar27 = (int)local_2e8;
LAB_00458f4b:
  uVar26 = 0xb;
LAB_00458f51:
  sqlite3_free(local_240);
LAB_00458334:
  puVar45 = local_108 + 1;
  puVar58 = puVar45 + lVar37;
  while( true ) {
    if (local_108[0] != 0) {
      sqlite3PagerUnrefNotNull(*(undefined8 *)(local_108[0] + 0x70));
    }
    if (puVar58 == puVar45) break;
    local_108[0] = *puVar45;
    puVar45 = puVar45 + 1;
  }
  if (iVar27 != 0) {
    puVar45 = local_108 + 4;
    puVar58 = puVar45 + iVar27;
    do {
      if (*puVar45 != 0) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(*puVar45 + 0x70));
      }
      puVar45 = puVar45 + 1;
    } while (puVar58 != puVar45);
  }
LAB_004583ba:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar26;
}

