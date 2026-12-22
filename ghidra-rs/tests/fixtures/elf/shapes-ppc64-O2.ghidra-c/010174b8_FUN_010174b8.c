
/* WARNING: Removing unreachable block (ram,0x01017654) */

long FUN_010174b8(ulong param_1,ulong param_2)

{
  long lVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  int iVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  
                    /* Unresolved local var: usize size@[???] */
  lVar1 = heap_PageAllocator_addr_hint;
  if (heap_defaultQueryPageSize_global_cached_result_0 == 0) {
    uVar7 = FUN_01017844(0x1e);
    heap_defaultQueryPageSize_global_cached_result_0 = uVar7 & ~((long)uVar7 >> 0x3f);
    lVar1 = heap_PageAllocator_addr_hint;
    if ((long)uVar7 < 1) {
      heap_defaultQueryPageSize_global_cached_result_0 = 0x40000;
    }
  }
  if (~heap_defaultQueryPageSize_global_cached_result_0 <= param_1) {
    heap_PageAllocator_addr_hint = lVar1;
    return 0;
  }
  lVar6 = 0;
                    /* Unresolved local var: anyopaque * rc@[???] */
  uVar8 = 1L << (param_2 & 0x3f);
  lVar2 = uVar8 - heap_defaultQueryPageSize_global_cached_result_0;
                    /* Unresolved local var: ?[*]align(4096)_u8 maybe_unaligned_hint@[???] */
  uVar7 = (param_1 + heap_defaultQueryPageSize_global_cached_result_0) - 1 &
          -heap_defaultQueryPageSize_global_cached_result_0;
  if (uVar8 < heap_defaultQueryPageSize_global_cached_result_0) {
    lVar2 = 0;
  }
  lVar3 = (lVar1 - uVar7 & -uVar8) - lVar2;
  if (lVar1 == 0) {
    lVar3 = 0;
  }
  heap_PageAllocator_addr_hint = lVar1;
  uVar4 = FUN_01017e80(lVar3,uVar7 + lVar2,3,0x22,0xffffffffffffffff,0);
  if (uVar4 == 0xffffffffffffffff) {
    __errno_location();
    return 0;
  }
                    /* Unresolved local var: usize addr@[???]
                       Unresolved local var: struct_{_usize,_u1_} ov@[???]
                       Unresolved local var: usize delta@[???] */
  if (0xc < (param_2 & 0x3f)) {
    lVar6 = 0;
    if (CARRY8(uVar4,uVar8 - 1)) goto LAB_010175e4;
    lVar6 = (uVar4 + (uVar8 - 1) & -uVar8) - uVar4;
  }
  lVar6 = uVar4 + lVar6;
LAB_010175e4:
  lVar3 = lVar6 - uVar4;
  if ((lVar3 != 0) && (iVar5 = FUN_01017d10(uVar4,lVar3), iVar5 == -1)) {
    __errno_location();
  }
  uVar8 = (uVar7 + lVar2) - lVar3;
  if ((uVar7 < uVar8) && (iVar5 = FUN_01017d10(lVar6 + uVar7,uVar8 - uVar7), iVar5 == -1)) {
    __errno_location();
  }
                    /* Unresolved local var: u8 * new_hint@[DW_OP_reg30(r30)] */
  if (heap_PageAllocator_addr_hint == lVar1) {
    heap_PageAllocator_addr_hint = storeDoubleWordConditionalIndexed(lVar6,0,0x1041198);
  }
  return lVar6;
}

