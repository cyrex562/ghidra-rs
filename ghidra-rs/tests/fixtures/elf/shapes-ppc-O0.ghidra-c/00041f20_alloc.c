
____u8 alloc(usize len,mem_Alignment alignment)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int unaff__r2;
  ulonglong uVar5;
  u32 uVar6;
  ____u8 puVar7;
  longlong lVar8;
  undefined1 *puVar9;
  uint uVar10;
  undefined4 *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  char in_RESERVE;
  
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize slot_size@[???]
                       Unresolved local var: u8 search_count@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  uVar5 = 0x20U - LZCOUNT(len - 1) & 0x3f;
  if (uVar5 <= ((ulonglong)alignment & 0x1f)) {
    uVar5 = (ulonglong)alignment & 0x1f;
  }
  uVar12 = 0;
  if (1 < uVar5) {
    uVar12 = uVar5 - 2;
  }
  if (0xf < (uVar12 & 0xffffffff)) {
    puVar7 = map(len,alignment);
    return puVar7;
  }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
  uVar13 = (ulonglong)*(uint *)(unaff__r2 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  iVar2 = 4 << ((uint)uVar12 & 0x3f);
  lVar8 = uVar13 * 0xc0;
  uVar5 = lVar8 + 0xa5440;
  uVar10 = (uint)((~uVar5 & 0xffffffff) << 3) & 0x18;
  uVar1 = *(uint *)uVar5;
  if ((uVar1 >> uVar10 & 0xff) == 0) {
    if (in_RESERVE != '\0') {
      uVar1 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar10) |
                         (ulonglong)(uint)(1 << uVar10),0,uVar5);
      *(uint *)uVar5 = uVar1;
    }
    sync(1);
  }
  else {
    uVar6 = getCpuCount();
    do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
      uVar13 = (uVar13 + 1) -
               (longlong)(int)((uVar13 + 1 & 0xffffffff) / (ulonglong)uVar6) * (longlong)(int)uVar6;
      lVar8 = uVar13 * 0xc0;
      uVar5 = lVar8 + 0xa5440;
      uVar10 = (uint)((~uVar5 & 0xffffffff) << 3) & 0x18;
      uVar1 = *(uint *)uVar5;
    } while ((uVar1 >> uVar10 & 0xff) != 0);
    if (in_RESERVE != '\0') {
      uVar1 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar10) |
                         (ulonglong)(uint)(1 << uVar10),0,uVar5);
      *(uint *)uVar5 = uVar1;
    }
    sync(1);
    *(int *)(unaff__r2 + -0x7000) = (int)uVar13;
  }
  puVar9 = heap_SmpAllocator_global + (int)lVar8;
                    /* Unresolved local var: usize next_addr@[???]
                       Unresolved local var: u32 cpu_count@[???]
                       Unresolved local var: u32 index@[???]
                       Unresolved local var: usize top_free_ptr@[???] */
  iVar3 = (uint)uVar12 * 4;
  puVar11 = (undefined4 *)(puVar9 + iVar3 + 0x40);
  puVar7 = (____u8)*puVar11;
  if (puVar7 == (____u8)0x0) {
    puVar11 = (undefined4 *)(puVar9 + iVar3);
    puVar7 = (____u8)*puVar11;
    if (((uint)puVar7 & 0x3ffff) == 0) {
      sync(1);
      heap_SmpAllocator_global[(int)lVar8 + 0x80] = 0;
      uVar6 = getCpuCount();
      uVar5 = (ulonglong)*(uint *)(unaff__r2 + -0x7000);
      do {
        uVar5 = (uVar5 + 1) -
                (longlong)(int)((uVar5 + 1 & 0xffffffff) / (ulonglong)uVar6) * (longlong)(int)uVar6;
        uVar12 = uVar5 * 0xc0 + 0xa5440;
        uVar10 = (uint)((~uVar12 & 0xffffffff) << 3) & 0x18;
        iVar4 = (int)(uVar5 * 0xc0);
        puVar9 = heap_SmpAllocator_global + iVar4;
        uVar1 = *(uint *)uVar12;
      } while ((uVar1 >> uVar10 & 0xff) != 0);
      if (in_RESERVE != '\0') {
        uVar1 = storeWordConditionalIndexed
                          ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar10) |
                           (ulonglong)(uint)(1 << uVar10),0,uVar12);
        *(uint *)uVar12 = uVar1;
      }
      sync(1);
      puVar11 = (undefined4 *)(puVar9 + iVar3 + 0x40);
      puVar7 = (____u8)*puVar11;
      *(int *)(unaff__r2 + -0x7000) = (int)uVar5;
      if (puVar7 != (____u8)0x0) goto LAB_00042018;
      puVar11 = (undefined4 *)(puVar9 + iVar3);
      puVar7 = (____u8)*puVar11;
      if (((uint)puVar7 & 0x3ffff) == 0) {
                    /* Unresolved local var: u8 * slab@[???] */
        puVar7 = map(0x40000,0x12);
        if (puVar7 == (____u8)0x0) {
          sync(1);
          heap_SmpAllocator_global[iVar4 + 0x80] = 0;
          return (____u8)0x0;
        }
        *puVar11 = puVar7 + iVar2;
        sync(1);
        heap_SmpAllocator_global[iVar4 + 0x80] = 0;
        return puVar7;
      }
    }
    *puVar11 = puVar7 + iVar2;
  }
  else {
LAB_00042018:
                    /* Unresolved local var: usize * node@[DW_OP_reg3(r3)] */
    *puVar11 = *(undefined4 *)puVar7;
  }
  sync(1);
  puVar9[0x80] = 0;
  return puVar7;
}

