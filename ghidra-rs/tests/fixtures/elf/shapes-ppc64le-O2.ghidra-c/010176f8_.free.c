
void _free(____align_8__u8 opt_old_base)

{
  undefined1 uVar1;
  ulong uVar2;
  ulong *puVar3;
  u32 uVar4;
  ulong uVar5;
  undefined1 *puVar6;
  long lVar7;
  ulong uVar8;
  long in_r13;
  ulong uVar9;
  long in_LR;
  
                    /* local function entry for global function free at {@address 010176f0} */
  if (opt_old_base != (____align_8__u8)0x0) {
    uVar2 = *(ulong *)(opt_old_base + -8) & 0x3f;
                    /* Unresolved local var: usize * node@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar8 = 0x40U - LZCOUNT((1L << uVar2) + (*(ulong *)(opt_old_base + -8) >> 6) + -1) & 0x7f;
    uVar5 = uVar2;
    if (uVar2 < uVar8) {
      uVar5 = uVar8;
    }
    uVar8 = uVar5 - 3;
    if (uVar5 < (uVar8 & 0xffffffff)) {
      uVar8 = 0;
    }
    if (0xe < (uVar8 & 0xffffffff)) {
      _heap_PageAllocator_unmap();
      return;
    }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar9 = (ulong)*(uint *)(in_r13 + -0x7000);
    uVar5 = uVar9 * 0x100;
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
        uVar9 = (uVar9 + 1) -
                (long)(int)((uVar9 + 1 & 0xffffffff) / (ulong)uVar4) * (long)(int)uVar4;
        uVar5 = uVar9 * 0x100 & 0xffffffff00;
        puVar6 = (undefined1 *)(uVar5 + 0x1030ef8);
        puVar3 = (ulong *)((long)puVar3 + (long)puVar6);
      } while ((*puVar3 & 0xffffffff) != 0);
      uVar1 = StoreByteConditionalIndexed(1,0,puVar6);
      *puVar6 = uVar1;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar9;
    }
    lVar7 = uVar5 + 0x1030e08 + (uVar8 & 0xffffffff) * 8;
    *(undefined8 *)(opt_old_base + -(1L << uVar2)) = *(undefined8 *)(lVar7 + 0x78);
    *(____align_8__u8 *)(lVar7 + 0x78) = opt_old_base + -(1L << uVar2);
    sync(1);
    *(undefined1 *)(uVar5 + 0x1030ef8) = 0;
  }
  return;
}

