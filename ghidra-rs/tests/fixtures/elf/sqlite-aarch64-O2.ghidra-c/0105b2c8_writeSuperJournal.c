
undefined8 writeSuperJournal(long param_1,byte *param_2)

{
  long lVar1;
  undefined1 auVar2 [16];
  undefined8 uVar3;
  long lVar4;
  uint uVar5;
  ulong uVar6;
  int iVar7;
  ulong uVar8;
  long lVar9;
  int iVar10;
  ulong uVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  uint local_48;
  undefined4 uStack_44;
  
  if ((param_2 == (byte *)0x0) || (*(char *)(param_1 + 9) == '\x04')) {
    return 0;
  }
  lVar4 = **(long **)(param_1 + 0x50);
  if (lVar4 != 0) {
    *(undefined1 *)(param_1 + 0x18) = 1;
    uVar5 = (uint)*param_2;
    if (*param_2 == 0) {
      uVar8 = 0;
      iVar10 = 0;
      uVar11 = 0;
    }
    else {
      uVar11 = 0;
      iVar10 = 0;
      do {
        iVar10 = iVar10 + uVar5;
        uVar5 = (uint)param_2[uVar11 + 1];
        uVar11 = uVar11 + 1;
      } while (uVar5 != 0);
      uVar8 = uVar11 & 0xffffffff;
    }
    lVar9 = *(long *)(param_1 + 0x60);
    if (*(char *)(param_1 + 0xc) != '\0') {
      if (lVar9 != 0) {
        uVar6 = (ulong)*(uint *)(param_1 + 0xb8);
        lVar1 = 0;
        if (uVar6 != 0) {
          lVar1 = (lVar9 + -1) / (long)uVar6;
        }
        lVar9 = uVar6 + uVar6 * lVar1;
      }
      *(long *)(param_1 + 0x60) = lVar9;
    }
    iVar7 = 0;
    if (*(long *)(param_1 + 0xc0) != 0) {
      iVar7 = (int)((long)sqlite3PendingByte / *(long *)(param_1 + 0xc0));
    }
    uVar5 = (iVar7 + 1U & 0xff00ff00) >> 8 | (iVar7 + 1U & 0xff00ff) << 8;
    local_48 = uVar5 >> 0x10 | uVar5 << 0x10;
    uVar3 = (**(code **)(lVar4 + 0x18))(*(long **)(param_1 + 0x50),&local_48,4,lVar9);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),param_2,uVar8,lVar9 + 4);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    iVar7 = (int)uVar8;
    auVar12._4_4_ = iVar7;
    auVar12._0_4_ = iVar7;
    auVar12._8_4_ = iVar7;
    auVar12._12_4_ = iVar7;
    lVar4 = lVar9 + 4 + uVar11;
    auVar13._8_8_ = 0xfffffff8;
    auVar13._0_8_ = 0xfffffff0ffffffe8;
    auVar13 = NEON_ushl(auVar12,auVar13,4);
    local_48 = CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
    uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),&local_48,4,lVar4);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    auVar14._4_4_ = iVar10;
    auVar14._0_4_ = iVar10;
    auVar14._8_4_ = iVar10;
    auVar14._12_4_ = iVar10;
    auVar2._8_8_ = 0xfffffff8;
    auVar2._0_8_ = 0xfffffff0ffffffe8;
    auVar13 = NEON_ushl(auVar14,auVar2,4);
    local_48 = CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
    uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),&local_48,4,lVar4 + 4);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),&aJournalMagic,8,lVar4 + 8);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    *(ulong *)(param_1 + 0x60) = *(long *)(param_1 + 0x60) + (ulong)(iVar7 + 0x14);
    uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x30))(*(long **)(param_1 + 0x50),&local_48);
    if ((int)uVar3 != 0) {
      return uVar3;
    }
    if (*(long *)(param_1 + 0x60) < CONCAT44(uStack_44,local_48)) {
      uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x20))();
      return uVar3;
    }
  }
  return 0;
}

