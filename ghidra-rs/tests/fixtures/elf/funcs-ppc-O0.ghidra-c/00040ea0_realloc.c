
____align_8__u8 realloc(____align_8__u8 opt_old_base,usize n)

{
  uint uVar1;
  int iVar2;
  int unaff__r2;
  uint uVar3;
  ____align_8__u8 puVar4;
  uint *puVar5;
  ____u8 puVar6;
  int *piVar7;
  u32 uVar8;
  ulonglong uVar9;
  uint new_len;
  uint uVar12;
  u8 *puVar13;
  longlong lVar10;
  ulonglong uVar11;
  usize uVar14;
  int iVar15;
  ulonglong uVar16;
  int iVar17;
  ulonglong uVar18;
  ____align_8__u8 old_addr;
  char in_RESERVE;
  
                    /* Unresolved local var: u8 * old_base@[???]
                       Unresolved local var: u32 new_size@[???]
                       Unresolved local var: c.malloc.Header old_header@[???]
                       Unresolved local var: u32 old_size@[???]
                       Unresolved local var: usize old_alignment_bytes@[???]
                       Unresolved local var: u8 * old_ptr@[???]
                       Unresolved local var: u8 * new_base@[???] */
  if (n == 0) {
                    /* Unresolved local var: u8 * old_base@[???]
                       Unresolved local var: c.malloc.Header old_header@[???]
                       Unresolved local var: mem.Alignment old_alignment@[???]
                       Unresolved local var: u32 old_size@[???]
                       Unresolved local var: usize old_alignment_bytes@[???]
                       Unresolved local var: u8 * old_ptr@[???] */
    if (opt_old_base == (____align_8__u8)0x0) {
      return (____align_8__u8)0x0;
    }
    uVar16 = (ulonglong)*(uint *)(opt_old_base + -4) & 0x1f;
    iVar2 = 1 << (int)uVar16;
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize * node@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar11 = 0x20U - LZCOUNT(iVar2 + (*(int *)(opt_old_base + -8) << 0x1b |
                                     *(uint *)(opt_old_base + -4) >> 5) + -1) & 0x3f;
    if (uVar11 <= uVar16) {
      uVar11 = uVar16;
    }
    uVar16 = 0;
    if (1 < uVar11) {
      uVar16 = uVar11 - 2;
    }
    if (0xf < (uVar16 & 0xffffffff)) {
      unmap();
      return (____align_8__u8)0x0;
    }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
    uVar18 = (ulonglong)*(uint *)(unaff__r2 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    lVar10 = uVar18 * 0xc0;
    uVar11 = lVar10 + 0xa3b40;
    uVar12 = (uint)((~uVar11 & 0xffffffff) << 3) & 0x18;
    uVar1 = *(uint *)uVar11;
    if ((uVar1 >> uVar12 & 0xff) == 0) {
      if (in_RESERVE != '\0') {
        uVar1 = storeWordConditionalIndexed
                          ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar12) |
                           (ulonglong)(uint)(1 << uVar12),0,uVar11);
        *(uint *)uVar11 = uVar1;
      }
      sync(1);
    }
    else {
      uVar8 = getCpuCount();
      do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
        uVar18 = (uVar18 + 1) -
                 (longlong)(int)((uVar18 + 1 & 0xffffffff) / (ulonglong)uVar8) *
                 (longlong)(int)uVar8;
        lVar10 = uVar18 * 0xc0;
        uVar11 = lVar10 + 0xa3b40;
        uVar12 = (uint)((~uVar11 & 0xffffffff) << 3) & 0x18;
        uVar1 = *(uint *)uVar11;
      } while ((uVar1 >> uVar12 & 0xff) != 0);
      if (in_RESERVE != '\0') {
        uVar1 = storeWordConditionalIndexed
                          ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar12) |
                           (ulonglong)(uint)(1 << uVar12),0,uVar11);
        *(uint *)uVar11 = uVar1;
      }
      sync(1);
      *(int *)(unaff__r2 + -0x7000) = (int)uVar18;
    }
    iVar17 = (int)((uVar16 & 0xffffffff) << 2) + (int)lVar10;
    *(undefined4 *)(opt_old_base + -iVar2) =
         *(undefined4 *)(heap_SmpAllocator_global + iVar17 + 0x40);
    *(____align_8__u8 *)(heap_SmpAllocator_global + iVar17 + 0x40) = opt_old_base + -iVar2;
    sync(1);
    heap_SmpAllocator_global[(int)lVar10 + 0x80] = 0;
    return (____align_8__u8)0x0;
  }
  if (opt_old_base == (____align_8__u8)0x0) {
                    /* Unresolved local var: u32 size@[DW_OP_reg30(r30)]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
    puVar5 = (uint *)alloc(n + 8,8);
    if (puVar5 != (uint *)0x0) {
                    /* Unresolved local var: c.malloc.Header * header@[???] */
      *puVar5 = n >> 0x1b;
      puVar5[1] = n << 5 | 3;
      return (____align_8__u8)(puVar5 + 2);
    }
    goto LAB_00041290;
  }
  uVar1 = *(uint *)(opt_old_base + -4);
  uVar16 = (ulonglong)uVar1 & 0x1f;
  uVar12 = *(int *)(opt_old_base + -8) << 0x1b | uVar1 >> 5;
  iVar2 = 1 << (int)uVar16;
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize new_class@[???] */
  iVar17 = iVar2 + uVar12 + -1;
  uVar11 = 0x20U - LZCOUNT(iVar17) & 0x3f;
  if (uVar11 <= uVar16) {
    uVar11 = uVar16;
  }
  uVar18 = 0;
  if (1 < uVar11) {
    uVar18 = uVar11 - 2;
  }
  iVar15 = (iVar2 + n) - 1;
  uVar11 = 0x20U - LZCOUNT(iVar15) & 0x3f;
  if (uVar11 <= uVar16) {
    uVar11 = uVar16;
  }
  uVar9 = 0;
  if (1 < uVar11) {
    uVar9 = uVar11 - 2;
  }
  old_addr = opt_old_base + -iVar2;
  puVar4 = old_addr;
  if ((uVar18 & 0xffffffff) < 0x10) {
    if ((uVar9 & 0x3f) == (uVar18 & 0x3f)) goto LAB_00041184;
  }
  else if (0xf < (uVar9 & 0x3f)) {
                    /* Unresolved local var: usize page_size@[???]
                       Unresolved local var: usize new_size_aligned@[???]
                       Unresolved local var: usize page_aligned_len@[???]
                       Unresolved local var: usize size@[???] */
    if (cached_result.raw == 0) {
      uVar3 = sysconf(0x1e);
      cached_result.raw = 0x40000;
      if (0 < (int)uVar3) {
        cached_result.raw = uVar3 & ~((int)uVar3 >> 0x1f);
      }
    }
    if (cached_result.raw >> (int)uVar16 != 0) {
      new_len = cached_result.raw + iVar15 & -cached_result.raw;
      uVar3 = cached_result.raw + iVar17 & -cached_result.raw;
      if (new_len == uVar3) {
LAB_00041184:
                    /* Unresolved local var: u8 * new_ptr@[DW_OP_reg4(r4)] */
        puVar4 = puVar4 + iVar2;
        goto LAB_0004127c;
      }
                    /* Unresolved local var: anyopaque * rc@[???] */
      puVar4 = __mremap(old_addr,uVar3,new_len,1,0);
      if (puVar4 == (____align_8__u8)0xffffffff) {
        __errno_location();
      }
      else if (puVar4 != (____align_8__u8)0x0) goto LAB_00041184;
    }
  }
                    /* Unresolved local var: u8 * new_ptr@[???]
                       Unresolved local var: u8 * new_base@[???]
                       Unresolved local var: u32 copy_len@[???] */
  puVar6 = alloc(iVar2 + n,(mem_Alignment)uVar1);
  if (puVar6 == (____u8)0x0) {
LAB_00041290:
    piVar7 = __errno_location();
    *piVar7 = 0xc;
    return (____align_8__u8)0x0;
  }
  uVar14 = n;
  if (uVar12 <= n) {
    uVar14 = uVar12;
  }
  if (uVar14 != 0) {
    puVar4 = opt_old_base + -1;
    puVar13 = puVar6 + iVar2 + -1;
    do {
      puVar4 = puVar4 + 1;
      puVar13 = puVar13 + 1;
      *puVar13 = *puVar4;
      uVar14 = uVar14 - 1;
    } while (uVar14 != 0);
  }
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize * node@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  puVar4 = puVar6 + iVar2;
  if ((uVar18 & 0x3f) < 0x10) {
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
    uVar16 = (ulonglong)*(uint *)(unaff__r2 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    lVar10 = uVar16 * 0xc0;
    uVar11 = lVar10 + 0xa3b40;
    uVar3 = (uint)((~uVar11 & 0xffffffff) << 3) & 0x18;
    uVar12 = *(uint *)uVar11;
    if ((uVar12 >> uVar3 & 0xff) == 0) {
      if (in_RESERVE != '\0') {
        uVar12 = storeWordConditionalIndexed
                           ((ulonglong)uVar12 & ~(ulonglong)(uint)(0xff << uVar3) |
                            (ulonglong)(uint)(1 << uVar3),0,uVar11);
        *(uint *)uVar11 = uVar12;
      }
      sync(1);
    }
    else {
      uVar8 = getCpuCount();
      do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
        uVar16 = (uVar16 + 1) -
                 (longlong)(int)((uVar16 + 1 & 0xffffffff) / (ulonglong)uVar8) *
                 (longlong)(int)uVar8;
        lVar10 = uVar16 * 0xc0;
        uVar11 = lVar10 + 0xa3b40;
        uVar3 = (uint)((~uVar11 & 0xffffffff) << 3) & 0x18;
        uVar12 = *(uint *)uVar11;
      } while ((uVar12 >> uVar3 & 0xff) != 0);
      if (in_RESERVE != '\0') {
        uVar12 = storeWordConditionalIndexed
                           ((ulonglong)uVar12 & ~(ulonglong)(uint)(0xff << uVar3) |
                            (ulonglong)(uint)(1 << uVar3),0,uVar11);
        *(uint *)uVar11 = uVar12;
      }
      sync(1);
      *(int *)(unaff__r2 + -0x7000) = (int)uVar16;
    }
    iVar2 = ((uint)((uVar18 & 0xffffffff) << 2) & 0xfc) + (int)lVar10;
    *(undefined4 *)old_addr = *(undefined4 *)(heap_SmpAllocator_global + iVar2 + 0x40);
    *(____align_8__u8 *)(heap_SmpAllocator_global + iVar2 + 0x40) = old_addr;
    sync(1);
    heap_SmpAllocator_global[(int)lVar10 + 0x80] = 0;
  }
  else {
    unmap();
  }
LAB_0004127c:
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_breg3(r3): 0;
                       DW_OP_plus_uconst: 4294967288; DW_OP_stack_value] */
  *(usize *)(puVar4 + -8) = n >> 0x1b;
  *(usize *)(puVar4 + -4) = n << 5 | uVar1 & 0x1f;
  return puVar4;
}

