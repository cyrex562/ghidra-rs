
uint freePage2(long *param_1,undefined1 *param_2,uint param_3)

{
  undefined4 uVar1;
  int iVar2;
  short sVar3;
  uint uVar4;
  uint uVar5;
  undefined1 *puVar6;
  undefined8 uVar7;
  long lVar8;
  long *plVar9;
  long lVar10;
  code *pcVar11;
  undefined8 uVar12;
  long lVar13;
  uint uVar14;
  long lVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  uint local_64;
  undefined1 *local_60;
  long local_58;
  
  local_58 = 0;
  if ((param_3 < 2) || (*(uint *)(param_1 + 8) < param_3)) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1191a,&DAT_01004379);
    return 0xb;
  }
  lVar15 = param_1[3];
  if (param_2 == (undefined1 *)0x0) {
    lVar10 = *param_1;
    lVar8 = (*DAT_01118628)(*(undefined8 *)(*(long *)(lVar10 + 0x118) + 0x40),param_3,0);
    if (lVar8 == 0) {
LAB_01074844:
      local_60 = (undefined1 *)0x0;
    }
    else {
      plVar9 = *(long **)(lVar8 + 8);
      lVar10 = *(long *)(lVar10 + 0x118);
      if (*plVar9 == 0) {
        plVar9 = (long *)pcacheFetchFinishWithInit(lVar10,param_3,lVar8);
        if (plVar9 == (long *)0x0) goto LAB_01074844;
      }
      else {
        sVar3 = *(short *)((long)plVar9 + 0x36);
        *(int *)(lVar10 + 0x18) = *(int *)(lVar10 + 0x18) + 1;
        *(short *)((long)plVar9 + 0x36) = sVar3 + 1;
      }
      local_60 = (undefined1 *)plVar9[2];
      if (param_3 != *(uint *)(local_60 + 4)) {
        lVar8 = plVar9[1];
        *(long **)(local_60 + 0x70) = plVar9;
        *(uint *)(local_60 + 4) = param_3;
        *(long **)(local_60 + 0x48) = param_1;
        *(long *)(local_60 + 0x50) = lVar8;
        local_60[9] = 0;
      }
    }
  }
  else {
    lVar8 = *(long *)(param_2 + 0x70);
    iVar2 = *(int *)(*(long *)(lVar8 + 0x18) + 0x18);
    *(short *)(lVar8 + 0x36) = *(short *)(lVar8 + 0x36) + 1;
    *(int *)(*(long *)(lVar8 + 0x18) + 0x18) = iVar2 + 1;
    local_60 = param_2;
  }
  puVar6 = local_60;
  lVar8 = *(long *)(lVar15 + 0x70);
  lVar10 = *(long *)(lVar8 + 0x28);
  if (((*(ushort *)(lVar8 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar10 + 0x20) < *(uint *)(lVar8 + 0x30))) {
    uVar5 = *(uint *)(lVar10 + 0x30);
    if (*(uint *)(lVar10 + 0x30) == 0) {
      if (*(uint *)(lVar10 + 0xc0) < *(uint *)(lVar10 + 0xb8)) {
        local_64 = pagerWriteLargeSector();
      }
      else {
        local_64 = pager_write(lVar8);
      }
      goto LAB_01074900;
    }
    goto joined_r0x01074914;
  }
  if (*(int *)(lVar10 + 0x80) == 0) {
    local_64 = 0;
  }
  else {
    local_64 = subjournalPageIfRequired(lVar8);
LAB_01074900:
    uVar5 = local_64;
    if (local_64 != 0) goto joined_r0x01074914;
  }
  uVar5 = *(uint *)(*(long *)(lVar15 + 0x50) + 0x24);
  uVar5 = (uVar5 & 0xff00ff00) >> 8 | (uVar5 & 0xff00ff) << 8;
  uVar4 = uVar5 >> 0x10 | uVar5 << 0x10;
  uVar5 = uVar4 + 1;
  uVar5 = (uVar5 & 0xff00ff00) >> 8 | (uVar5 & 0xff00ff) << 8;
  *(uint *)(*(long *)(lVar15 + 0x50) + 0x24) = uVar5 >> 0x10 | uVar5 << 0x10;
  if ((*(ushort *)(param_1 + 5) >> 2 & 1) == 0) {
LAB_010749fc:
    if (*(char *)((long)param_1 + 0x21) != '\0') {
      ptrmapPut(param_1,param_3,2,0,&local_64);
      uVar5 = local_64;
      if (local_64 != 0) goto joined_r0x01074914;
    }
    uVar14 = 0;
    if (uVar4 == 0) {
LAB_01074c68:
      if (puVar6 == (undefined1 *)0x0) {
        uVar5 = btreeGetPage(param_1,param_3,&local_60,0);
        puVar6 = local_60;
        if (uVar5 != 0) goto joined_r0x01074914;
      }
      uVar5 = sqlite3PagerWrite(*(undefined8 *)(puVar6 + 0x70));
      if (uVar5 == 0) {
        auVar18._4_4_ = uVar14;
        auVar18._0_4_ = uVar14;
        auVar18._8_4_ = uVar14;
        auVar18._12_4_ = uVar14;
        auVar20._8_8_ = 0xfffffff8;
        auVar20._0_8_ = 0xfffffff0ffffffe8;
        auVar18 = NEON_ushl(auVar18,auVar20,4);
        auVar17._4_4_ = param_3;
        auVar17._0_4_ = param_3;
        auVar17._8_4_ = param_3;
        auVar17._12_4_ = param_3;
        auVar17 = NEON_ushl(auVar17,auVar20,4);
        **(undefined4 **)(puVar6 + 0x50) =
             CONCAT13(auVar18[0xc],CONCAT12(auVar18[8],CONCAT11(auVar18[4],auVar18[0])));
        *(undefined4 *)(*(long *)(puVar6 + 0x50) + 4) = 0;
        *(uint *)(*(long *)(lVar15 + 0x50) + 0x20) =
             CONCAT13(auVar17[0xc],CONCAT12(auVar17[8],CONCAT11(auVar17[4],auVar17[0])));
      }
      else {
      }
    }
    else {
      uVar5 = *(uint *)(*(long *)(lVar15 + 0x50) + 0x20);
      uVar5 = (uVar5 & 0xff00ff00) >> 8 | (uVar5 & 0xff00ff) << 8;
      uVar14 = uVar5 >> 0x10 | uVar5 << 0x10;
      if (*(uint *)(param_1 + 8) < uVar14) {
        uVar1 = 0x11949;
LAB_01074a70:
        uVar5 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar1,&DAT_01004379);
      }
      else {
        uVar5 = btreeGetPage(param_1,uVar14,&local_58,0);
        lVar8 = local_58;
        if (uVar5 == 0) {
          uVar5 = *(uint *)(*(long *)(local_58 + 0x50) + 4);
          uVar5 = (uVar5 & 0xff00ff00) >> 8 | (uVar5 & 0xff00ff) << 8;
          uVar4 = uVar5 >> 0x10 | uVar5 << 0x10;
          if ((*(uint *)(param_1 + 7) >> 2) - 2 < uVar4) {
            uVar1 = 0x11954;
            goto LAB_01074a70;
          }
          if ((*(uint *)(param_1 + 7) >> 2) - 8 <= uVar4) goto LAB_01074c68;
          uVar5 = sqlite3PagerWrite(*(undefined8 *)(local_58 + 0x70));
          if (uVar5 == 0) {
            auVar16._4_4_ = param_3;
            auVar16._0_4_ = param_3;
            auVar16._8_4_ = param_3;
            auVar16._12_4_ = param_3;
            auVar19._8_8_ = 0xfffffff8;
            auVar19._0_8_ = 0xfffffff0ffffffe8;
            uVar5 = (uVar4 + 1 & 0xff00ff00) >> 8 | (uVar4 + 1 & 0xff00ff) << 8;
            auVar17 = NEON_ushl(auVar16,auVar19,4);
            *(uint *)(*(long *)(lVar8 + 0x50) + 4) = uVar5 >> 0x10 | uVar5 << 0x10;
            *(uint *)(*(long *)(lVar8 + 0x50) + (ulong)(uVar4 * 4 + 8)) =
                 CONCAT13(auVar17[0xc],CONCAT12(auVar17[8],CONCAT11(auVar17[4],auVar17[0])));
            if ((puVar6 != (undefined1 *)0x0) && ((*(ushort *)(param_1 + 5) >> 2 & 1) == 0)) {
              lVar15 = *(long *)(puVar6 + 0x70);
              if ((*(char *)(*(long *)(lVar15 + 0x28) + 0x10) == '\0') &&
                 (((*(ushort *)(lVar15 + 0x34) >> 1 & 1) != 0 &&
                  (*(int *)(*(long *)(lVar15 + 0x28) + 0x80) == 0)))) {
                *(ushort *)(lVar15 + 0x34) = *(ushort *)(lVar15 + 0x34) & 0xfffb | 0x10;
              }
            }
            uVar5 = btreeSetHasContent(param_1,param_3);
          }
        }
      }
joined_r0x01074914:
      if (puVar6 == (undefined1 *)0x0) goto LAB_01074974;
    }
  }
  else {
    if (puVar6 == (undefined1 *)0x0) {
      uVar5 = btreeGetPage(param_1,param_3,&local_60,0);
      puVar6 = local_60;
      if (uVar5 != 0) goto joined_r0x01074914;
    }
    lVar8 = *(long *)(puVar6 + 0x70);
    lVar10 = *(long *)(lVar8 + 0x28);
    if (((*(ushort *)(lVar8 + 0x34) >> 2 & 1) != 0) &&
       (*(uint *)(lVar8 + 0x30) <= *(uint *)(lVar10 + 0x20))) {
      if (*(int *)(lVar10 + 0x80) != 0) {
        local_64 = subjournalPageIfRequired(lVar8);
        goto LAB_01074b40;
      }
      local_64 = 0;
LAB_01074ba4:
      fastMemset(*(____u8 *)(puVar6 + 0x50),0,(ulong)*(uint *)(*(long *)(puVar6 + 0x48) + 0x34));
      goto LAB_010749fc;
    }
    uVar5 = *(uint *)(lVar10 + 0x30);
    if (*(uint *)(lVar10 + 0x30) == 0) {
      if (*(uint *)(lVar10 + 0xc0) < *(uint *)(lVar10 + 0xb8)) {
        local_64 = pagerWriteLargeSector();
      }
      else {
        local_64 = pager_write(lVar8);
      }
LAB_01074b40:
      uVar5 = local_64;
      if (local_64 == 0) goto LAB_01074ba4;
    }
  }
  lVar15 = *(long *)(puVar6 + 0x70);
  *puVar6 = 0;
  if ((*(ushort *)(lVar15 + 0x34) >> 5 & 1) == 0) {
    sqlite3PcacheRelease();
  }
  else {
    lVar8 = *(long *)(lVar15 + 0x28);
    iVar2 = *(int *)(lVar15 + 0x30);
    uVar7 = *(undefined8 *)(lVar15 + 8);
    lVar10 = *(long *)(lVar8 + 0xc0);
    plVar9 = *(long **)(lVar8 + 0x48);
    lVar13 = *plVar9;
    uVar12 = *(undefined8 *)(lVar8 + 0xa8);
    *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
    pcVar11 = *(code **)(lVar13 + 0x90);
    *(long *)(lVar8 + 0xa8) = lVar15;
    *(undefined8 *)(lVar15 + 0x20) = uVar12;
    (*pcVar11)(plVar9,lVar10 * (ulong)(iVar2 - 1),uVar7);
  }
LAB_01074974:
  if (local_58 != 0) {
    lVar15 = *(long *)(local_58 + 0x70);
    if ((*(ushort *)(lVar15 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar8 = *(long *)(lVar15 + 0x28);
      iVar2 = *(int *)(lVar15 + 0x30);
      uVar7 = *(undefined8 *)(lVar15 + 8);
      lVar10 = *(long *)(lVar8 + 0xc0);
      plVar9 = *(long **)(lVar8 + 0x48);
      lVar13 = *plVar9;
      uVar12 = *(undefined8 *)(lVar8 + 0xa8);
      *(int *)(lVar8 + 0x98) = *(int *)(lVar8 + 0x98) + -1;
      pcVar11 = *(code **)(lVar13 + 0x90);
      *(long *)(lVar8 + 0xa8) = lVar15;
      *(undefined8 *)(lVar15 + 0x20) = uVar12;
      (*pcVar11)(plVar9,lVar10 * (ulong)(iVar2 - 1),uVar7);
    }
  }
  return uVar5;
}

