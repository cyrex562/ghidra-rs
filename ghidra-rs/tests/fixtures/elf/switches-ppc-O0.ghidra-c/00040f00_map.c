
____u8 map(usize n,mem_Alignment alignment)

{
  int iVar1;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  long lVar2;
  void *pvVar3;
  int iVar4;
  int iVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  char in_RESERVE;
  off_t in_stack_ffffffd8;
  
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
                    /* Unresolved local var: usize size@[???] */
  uVar6 = (ulonglong)cached_result.raw;
  if (uVar6 == 0) {
    lVar2 = sysconf(0x1e);
    uVar6 = 0x40000;
    if (0 < lVar2) {
      uVar6 = CONCAT44(extraout_var,lVar2) & ~(longlong)(lVar2 >> 0x1f);
    }
    cached_result.raw = (usize)uVar6;
    lVar11 = 0;
    if ((~uVar6 & 0xffffffff) <= (ulonglong)n) goto LAB_000410b0;
  }
  else {
    lVar11 = 0;
    if ((~uVar6 & 0xffffffff) <= (ulonglong)n) goto LAB_000410b0;
  }
  iVar1 = heap_PageAllocator_addr_hint;
  uVar9 = (ulonglong)(uint)(1 << (alignment & 0x1f));
  uVar8 = (n + uVar6) - 1 & -uVar6;
  lVar7 = 0;
  if (uVar6 <= uVar9) {
    lVar7 = uVar9 - uVar6;
  }
                    /* Unresolved local var: ?[*]align(4096)_u8 maybe_unaligned_hint@[???] */
  pvVar3 = (void *)0x0;
  iVar5 = (int)uVar8;
  if (heap_PageAllocator_addr_hint != 0) {
    pvVar3 = (void *)((heap_PageAllocator_addr_hint - iVar5 & (uint)-uVar9) - (int)lVar7);
  }
                    /* Unresolved local var: anyopaque * rc@[???] */
  pvVar3 = __mmap(pvVar3,(size_t)(uVar8 + lVar7),3,0x22,-1,in_stack_ffffffd8);
  uVar6 = CONCAT44(extraout_var_00,pvVar3);
  if (pvVar3 == (void *)0xffffffff) {
    __errno_location();
    lVar11 = 0;
    goto LAB_000410b0;
  }
                    /* Unresolved local var: usize addr@[???]
                       Unresolved local var: struct_{_usize,_u1_} ov@[???]
                       Unresolved local var: usize delta@[???] */
  lVar11 = 0;
  if ((alignment & 0x1f) < 0xd) {
LAB_0004103c:
    lVar11 = uVar6 + lVar11;
  }
  else {
    lVar11 = 0;
    if (!CARRY8(uVar6,uVar9 - 1)) {
      lVar11 = (uVar6 + (uVar9 - 1) & -uVar9) - uVar6;
      goto LAB_0004103c;
    }
  }
  lVar10 = lVar11 - uVar6;
  if ((lVar10 != 0) && (iVar4 = __munmap(pvVar3,(size_t)lVar10), iVar4 == -1)) {
    __errno_location();
  }
  uVar6 = (uVar8 + lVar7) - lVar10;
  if (((uVar8 & 0xffffffff) < (uVar6 & 0xffffffff)) &&
     (iVar5 = __munmap((void *)((int)lVar11 + iVar5),(int)uVar6 - iVar5), iVar5 == -1)) {
    __errno_location();
  }
                    /* Unresolved local var: u8 * new_hint@[DW_OP_reg30(r30)] */
  if ((heap_PageAllocator_addr_hint == iVar1) && (in_RESERVE != '\0')) {
    heap_PageAllocator_addr_hint = storeWordConditionalIndexed(lVar11,0xa4000,4);
  }
LAB_000410b0:
  return (____u8)lVar11;
}

