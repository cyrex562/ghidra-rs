
____u8 _heap_SmpAllocator_alloc(usize len,mem_Alignment alignment)

{
  undefined1 uVar1;
  long lVar2;
  ulong *puVar3;
  u32 uVar4;
  ulong uVar5;
  undefined1 *puVar6;
  ____u8 puVar7;
  long *plVar8;
  ulong uVar9;
  long in_r13;
  ulong uVar10;
  undefined8 *puVar11;
  long lVar12;
  long in_LR;
  
                    /* local function entry for global function heap.SmpAllocator.alloc at
                       {@address 010172a0} */
  uVar9 = 0x40U - LZCOUNT(len - 1) & 0x7f;
  uVar5 = (ulong)alignment & 0x3f;
  if (((ulong)alignment & 0x3f) < uVar9) {
    uVar5 = uVar9;
  }
  uVar9 = uVar5 - 3;
  if (uVar5 < (uVar9 & 0xffffffff)) {
    uVar9 = 0;
  }
  if (0xe < (uVar9 & 0xffffffff)) {
    puVar7 = _heap_PageAllocator_map(len,alignment);
    return puVar7;
  }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
  uVar10 = (ulong)*(uint *)(in_r13 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  uVar5 = uVar10 * 0x100;
  puVar6 = (undefined1 *)(uVar5 + 0x1030ef8);
  puVar3 = (ulong *)(puVar6 + in_LR);
  if ((*puVar3 & 0xffffffff) == 0) {
    uVar1 = StoreByteConditionalIndexed(1,0,puVar6);
    *puVar6 = uVar1;
    sync(1);
  }
  else {
    uVar4 = _heap_SmpAllocator_getCpuCount();
    do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
      uVar10 = (uVar10 + 1) -
               (long)(int)((uVar10 + 1 & 0xffffffff) / (ulong)uVar4) * (long)(int)uVar4;
      uVar5 = uVar10 * 0x100 & 0xffffffff00;
      puVar6 = (undefined1 *)(uVar5 + 0x1030ef8);
      puVar3 = (ulong *)((long)puVar3 + (long)puVar6);
    } while ((*puVar3 & 0xffffffff) != 0);
    uVar1 = StoreByteConditionalIndexed(1,0,puVar6);
    *puVar6 = uVar1;
    sync(1);
    *(int *)(in_r13 + -0x7000) = (int)uVar10;
  }
                    /* Unresolved local var: usize next_addr@[???]
                       Unresolved local var: u32 cpu_count@[???]
                       Unresolved local var: u32 index@[???]
                       Unresolved local var: usize top_free_ptr@[???] */
  lVar12 = uVar5 + 0x1030e08;
  lVar2 = (uVar9 & 0xffffffff) * 8;
  plVar8 = (long *)(lVar12 + lVar2 + 0x78);
  puVar7 = (____u8)*plVar8;
  if (puVar7 == (____u8)0x0) {
    puVar11 = (undefined8 *)(lVar12 + lVar2);
    puVar7 = (____u8)*puVar11;
    if (((ulong)puVar7 & 0x3ffff) == 0) {
      sync(1);
      *(undefined1 *)(uVar5 + 0x1030ef8) = 0;
      uVar4 = _heap_SmpAllocator_getCpuCount();
      uVar5 = (ulong)*(uint *)(in_r13 + -0x7000);
      do {
        uVar5 = (uVar5 + 1) -
                (long)(int)((uVar5 + 1 & 0xffffffff) / (ulong)uVar4) * (long)(int)uVar4;
        uVar10 = uVar5 * 0x100 & 0xffffffff00;
        lVar12 = uVar10 + 0x1030e08;
        puVar6 = (undefined1 *)(uVar10 + 0x1030ef8);
        puVar3 = (ulong *)((long)puVar3 + (long)puVar6);
      } while ((*puVar3 & 0xffffffff) != 0);
      uVar1 = StoreByteConditionalIndexed(1,0,puVar6);
      *puVar6 = uVar1;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar5;
      plVar8 = (long *)(lVar12 + lVar2 + 0x78);
      puVar7 = (____u8)*plVar8;
      if (puVar7 != (____u8)0x0) goto LAB_0101735c;
      puVar11 = (undefined8 *)(lVar12 + lVar2);
      puVar7 = (____u8)*puVar11;
                    /* Unresolved local var: u8 * slab@[???] */
      if ((((ulong)puVar7 & 0x3ffff) == 0) &&
         (puVar7 = _heap_PageAllocator_map(0x40000,0x12), puVar7 == (____u8)0x0)) {
        sync(1);
        *(undefined1 *)(uVar10 + 0x1030ef8) = 0;
        return (____u8)0x0;
      }
    }
    *puVar11 = puVar7 + (8L << (uVar9 & 0x7f));
  }
  else {
LAB_0101735c:
                    /* Unresolved local var: usize * node@[DW_OP_reg3(r3)] */
    *plVar8 = *(long *)puVar7;
  }
  sync(1);
  *(undefined1 *)(lVar12 + 0xf0) = 0;
  return puVar7;
}

