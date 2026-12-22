
/* WARNING: Removing unreachable block (ram,0x01017654) */

____u8 map(usize n,mem_Alignment alignment)

{
  ulong uVar1;
  long lVar2;
  long lVar3;
  int iVar5;
  long *plVar4;
  long in_r12;
  long lVar6;
  ulong uVar7;
  long lVar8;
  ulong uVar9;
  ____u8 puVar10;
  
                    /* Unresolved local var: usize page_size@[???]
                       Unresolved local var: usize alignment_bytes@[???]
                       Unresolved local var: usize page_aligned_len@[???]
                       Unresolved local var: usize max_drop_len@[???]
                       Unresolved local var: ?[*]align(4096)_u8 maybe_unaligned_hint@[???]
                       Unresolved local var: usize overalloc_len@[???]
                       Unresolved local var: ?[*]align(4096)_u8 hint@[???]
                       Unresolved local var: u8 * result_ptr@[???]
                       Unresolved local var: usize drop_len@[???]
                       Unresolved local var: usize remaining_len@[???] */
  uVar1 = *(ulong *)(in_r12 + 0x29cd8);
  if (uVar1 == 0) {
    uVar7 = FUN_01017844(0x1e);
    uVar1 = uVar7 & ~((long)uVar7 >> 0x3f);
    if ((long)uVar7 < 1) {
      uVar1 = 0x40000;
    }
    *(ulong *)(in_r12 + 0x29cd8) = uVar1;
  }
  if (~uVar1 <= n) {
    return (____u8)0x0;
  }
  lVar6 = 0;
  uVar9 = 1L << ((ulong)alignment & 0x3f);
  lVar2 = uVar9 - uVar1;
  uVar7 = (n + uVar1) - 1 & -uVar1;
  if (uVar9 < uVar1) {
    lVar2 = 0;
  }
  lVar8 = *(long *)(in_r12 + 0x29ce8);
  lVar3 = (lVar8 - uVar7 & -uVar9) - lVar2;
  if (lVar8 == 0) {
    lVar3 = 0;
  }
  uVar1 = FUN_01017e80(lVar3,uVar7 + lVar2,3,0x22,0xffffffffffffffff,0);
  if (uVar1 == 0xffffffffffffffff) {
    __errno_location();
    return (____u8)0x0;
  }
  if (0xc < ((ulong)alignment & 0x3f)) {
    puVar10 = (____u8)0x0;
    if (CARRY8(uVar1,uVar9 - 1)) goto LAB_010175e4;
    lVar6 = (uVar1 + (uVar9 - 1) & -uVar9) - uVar1;
  }
  puVar10 = (____u8)(uVar1 + lVar6);
LAB_010175e4:
  lVar6 = (long)puVar10 - uVar1;
  if ((lVar6 != 0) && (iVar5 = FUN_01017d10(uVar1,lVar6), iVar5 == -1)) {
    __errno_location();
  }
  uVar1 = (uVar7 + lVar2) - lVar6;
  if ((uVar7 < uVar1) && (iVar5 = FUN_01017d10(puVar10 + uVar7,uVar1 - uVar7), iVar5 == -1)) {
    __errno_location();
  }
  plVar4 = (long *)(in_r12 + 0x29ce8);
  if (*plVar4 == lVar8) {
    lVar2 = storeDoubleWordConditionalIndexed(puVar10,0,plVar4);
    *plVar4 = lVar2;
  }
  return puVar10;
}

