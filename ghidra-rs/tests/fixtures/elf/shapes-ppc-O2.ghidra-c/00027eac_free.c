
void free(____align_8__u8 opt_old_base)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int unaff__r2;
  ulonglong uVar4;
  u32 uVar5;
  longlong lVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  char in_RESERVE;
  
                    /* Unresolved local var: u8 * old_base@[???]
                       Unresolved local var: c.malloc.Header old_header@[???]
                       Unresolved local var: mem.Alignment old_alignment@[???]
                       Unresolved local var: u32 old_size@[???]
                       Unresolved local var: usize old_alignment_bytes@[???]
                       Unresolved local var: u8 * old_ptr@[???] */
  if (opt_old_base != (____align_8__u8)0x0) {
    uVar8 = (ulonglong)*(uint *)(opt_old_base + -4) & 0x1f;
    iVar2 = 1 << (int)uVar8;
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize * node@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar4 = 0x20U - LZCOUNT(iVar2 + (*(int *)(opt_old_base + -8) << 0x1b |
                                    *(uint *)(opt_old_base + -4) >> 5) + -1) & 0x3f;
    if (uVar4 <= uVar8) {
      uVar4 = uVar8;
    }
    uVar8 = 0;
    if (1 < uVar4) {
      uVar8 = uVar4 - 2;
    }
    if ((uVar8 & 0xffffffff) < 0x10) {
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
      uVar9 = (ulonglong)*(uint *)(unaff__r2 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
      lVar6 = uVar9 * 0xc0;
      uVar4 = lVar6 + 0x49640;
      uVar7 = (uint)((~uVar4 & 0xffffffff) << 3) & 0x18;
      uVar1 = *(uint *)uVar4;
      if ((uVar1 >> uVar7 & 0xff) == 0) {
        if (in_RESERVE != '\0') {
          uVar1 = storeWordConditionalIndexed
                            ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar7) |
                             (ulonglong)(uint)(1 << uVar7),0,uVar4);
          *(uint *)uVar4 = uVar1;
        }
        sync(1);
      }
      else {
        uVar5 = getCpuCount();
        do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
          uVar9 = (uVar9 + 1) -
                  (longlong)(int)((uVar9 + 1 & 0xffffffff) / (ulonglong)uVar5) *
                  (longlong)(int)uVar5;
          lVar6 = uVar9 * 0xc0;
          uVar4 = lVar6 + 0x49640;
          uVar7 = (uint)((~uVar4 & 0xffffffff) << 3) & 0x18;
          uVar1 = *(uint *)uVar4;
        } while ((uVar1 >> uVar7 & 0xff) != 0);
        if (in_RESERVE != '\0') {
          uVar1 = storeWordConditionalIndexed
                            ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar7) |
                             (ulonglong)(uint)(1 << uVar7),0,uVar4);
          *(uint *)uVar4 = uVar1;
        }
        sync(1);
        *(int *)(unaff__r2 + -0x7000) = (int)uVar9;
      }
      iVar3 = (int)((uVar8 & 0xffffffff) << 2) + (int)lVar6;
      *(undefined4 *)(opt_old_base + -iVar2) =
           *(undefined4 *)(heap_SmpAllocator_global + iVar3 + 0x40);
      *(____align_8__u8 *)(heap_SmpAllocator_global + iVar3 + 0x40) = opt_old_base + -iVar2;
      sync(1);
      heap_SmpAllocator_global[(int)lVar6 + 0x80] = 0;
    }
    else {
      unmap();
    }
  }
  return;
}

