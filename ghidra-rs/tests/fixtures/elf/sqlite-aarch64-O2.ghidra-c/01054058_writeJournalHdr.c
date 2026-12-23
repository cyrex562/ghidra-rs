
undefined8 writeJournalHdr(long param_1)

{
  uint uVar1;
  undefined4 uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  uint uVar5;
  undefined8 uVar6;
  ulong uVar7;
  long lVar8;
  ulong uVar9;
  long *plVar10;
  undefined8 *puVar11;
  ulong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  
  uVar1 = *(uint *)(param_1 + 0xb8);
  uVar7 = (ulong)uVar1;
  uVar9 = (ulong)*(uint *)(param_1 + 0x80);
  puVar11 = *(undefined8 **)(param_1 + 0x110);
  if (*(uint *)(param_1 + 0xc0) <= uVar1) {
    uVar1 = *(uint *)(param_1 + 0xc0);
  }
  uVar12 = (ulong)uVar1;
  if (0 < (int)*(uint *)(param_1 + 0x80)) {
    plVar10 = (long *)(*(long *)(param_1 + 0x78) + 8);
    do {
      if (*plVar10 == 0) {
        *plVar10 = *(long *)(param_1 + 0x60);
      }
      uVar9 = uVar9 - 1;
      plVar10 = plVar10 + 7;
    } while (uVar9 != 0);
  }
  if (*(long *)(param_1 + 0x60) == 0) {
    lVar8 = 0;
  }
  else {
    lVar8 = 0;
    if (uVar7 != 0) {
      lVar8 = (*(long *)(param_1 + 0x60) + -1) / (long)uVar7;
    }
    lVar8 = uVar7 + uVar7 * lVar8;
  }
  *(long *)(param_1 + 0x60) = lVar8;
  *(long *)(param_1 + 0x68) = lVar8;
  if (((*(char *)(param_1 + 0xb) == '\0') && (*(char *)(param_1 + 9) != '\x04')) &&
     ((**(long **)(param_1 + 0x48) == 0 ||
      (uVar5 = (**(code **)(**(long **)(param_1 + 0x48) + 0x60))(), (uVar5 >> 9 & 1) == 0)))) {
    *(undefined4 *)(puVar11 + 1) = 0;
    *puVar11 = 0;
  }
  else {
    *(undefined4 *)(puVar11 + 1) = 0xffffffff;
    *puVar11 = 0xd763a120f905d5d9;
  }
  sqlite3_randomness(4,param_1 + 0x38);
  uVar2 = *(undefined4 *)(param_1 + 0x38);
  auVar13._4_4_ = uVar2;
  auVar13._0_4_ = uVar2;
  auVar13._8_4_ = uVar2;
  auVar13._12_4_ = uVar2;
  auVar14._8_8_ = 0xfffffff8;
  auVar14._0_8_ = 0xfffffff0ffffffe8;
  auVar14 = NEON_ushl(auVar13,auVar14,4);
  *(uint *)((long)puVar11 + 0xc) =
       CONCAT13(auVar14[0xc],CONCAT12(auVar14[8],CONCAT11(auVar14[4],auVar14[0])));
  uVar2 = *(undefined4 *)(param_1 + 0x24);
  auVar15._4_4_ = uVar2;
  auVar15._0_4_ = uVar2;
  auVar15._8_4_ = uVar2;
  auVar15._12_4_ = uVar2;
  auVar3._8_8_ = 0xfffffff8;
  auVar3._0_8_ = 0xfffffff0ffffffe8;
  auVar14 = NEON_ushl(auVar15,auVar3,4);
  *(uint *)(puVar11 + 2) =
       CONCAT13(auVar14[0xc],CONCAT12(auVar14[8],CONCAT11(auVar14[4],auVar14[0])));
  uVar2 = *(undefined4 *)(param_1 + 0xb8);
  auVar16._4_4_ = uVar2;
  auVar16._0_4_ = uVar2;
  auVar16._8_4_ = uVar2;
  auVar16._12_4_ = uVar2;
  auVar4._8_8_ = 0xfffffff8;
  auVar4._0_8_ = 0xfffffff0ffffffe8;
  auVar14 = NEON_ushl(auVar16,auVar4,4);
  *(uint *)((long)puVar11 + 0x14) =
       CONCAT13(auVar14[0xc],CONCAT12(auVar14[8],CONCAT11(auVar14[4],auVar14[0])));
  uVar5 = (*(uint *)(param_1 + 0xc0) & 0xff00ff00) >> 8 |
          (*(uint *)(param_1 + 0xc0) & 0xff00ff) << 8;
  *(uint *)(puVar11 + 3) = uVar5 >> 0x10 | uVar5 << 0x10;
  fastMemset((____u8)((long)puVar11 + 0x1c),0,uVar12 - 0x1c);
  uVar5 = -uVar1;
  do {
    uVar5 = uVar5 + uVar1;
    if (*(uint *)(param_1 + 0xb8) <= uVar5) {
      return 0;
    }
    uVar6 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),puVar11,uVar12,*(undefined8 *)(param_1 + 0x60));
    *(ulong *)(param_1 + 0x60) = *(long *)(param_1 + 0x60) + uVar12;
  } while ((int)uVar6 == 0);
  return uVar6;
}

