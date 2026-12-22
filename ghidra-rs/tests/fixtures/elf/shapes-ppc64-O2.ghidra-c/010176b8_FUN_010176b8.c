
void FUN_010176b8(long param_1)

{
  atomic_Mutex aVar1;
  undefined1 uVar2;
  atomic_Mutex *paVar3;
  int iVar6;
  ulong uVar4;
  atomic_Mutex *paVar5;
  uint uVar7;
  long lVar8;
  ulong uVar9;
  undefined1 *puVar10;
  long in_r13;
  ulong uVar11;
  undefined8 *puVar12;
  long in_LR;
  
  if (param_1 != 0) {
    uVar4 = *(ulong *)(param_1 + -8) & 0x3f;
    puVar12 = (undefined8 *)(param_1 - (1L << uVar4));
    lVar8 = (1L << uVar4) + (*(ulong *)(param_1 + -8) >> 6);
                    /* Unresolved local var: usize * node@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar9 = 0x40U - LZCOUNT(lVar8 + -1) & 0x7f;
    if (uVar4 < uVar9) {
      uVar4 = uVar9;
    }
    uVar9 = uVar4 - 3;
    if (uVar4 < (uVar9 & 0xffffffff)) {
      uVar9 = 0;
    }
    if (0xe < (uVar9 & 0xffffffff)) {
      if (heap_defaultQueryPageSize_global_cached_result_0 == 0) {
        uVar4 = FUN_01017844(0x1e);
        heap_defaultQueryPageSize_global_cached_result_0 = uVar4 & ~((long)uVar4 >> 0x3f);
        if ((long)uVar4 < 1) {
          heap_defaultQueryPageSize_global_cached_result_0 = 0x40000;
        }
      }
      iVar6 = FUN_01017d10(puVar12,(lVar8 + heap_defaultQueryPageSize_global_cached_result_0) - 1 &
                                   -heap_defaultQueryPageSize_global_cached_result_0);
      if (iVar6 == -1) {
        __errno_location();
      }
      return;
    }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
    uVar11 = (ulong)*(uint *)(in_r13 + -0x7000);
    uVar4 = uVar11 * 0x100;
    paVar5 = &global.threads[uVar11].mutex;
    paVar3 = paVar5 + in_LR;
    if ((*(ulong *)paVar3 & 0xffffffff) == 0) {
      aVar1 = StoreByteConditionalIndexed(1,0,paVar5);
      *paVar5 = aVar1;
      sync(1);
    }
    else {
      uVar7 = FUN_010170a8();
      do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
        uVar11 = (uVar11 + 1) -
                 (long)(int)((uVar11 + 1 & 0xffffffff) / (ulong)uVar7) * (long)(int)uVar7;
        uVar4 = uVar11 * 0x100 & 0xffffffff00;
        puVar10 = (undefined1 *)((long)global.threads[0].frees + uVar4 + 0x78);
        paVar3 = paVar3 + (long)puVar10;
      } while ((*(ulong *)paVar3 & 0xffffffff) != 0);
      uVar2 = StoreByteConditionalIndexed(1,0,puVar10);
      *puVar10 = uVar2;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar11;
    }
    lVar8 = (uVar9 & 0xffffffff) * 8 + uVar4;
    *puVar12 = *(undefined8 *)((long)global.threads[0].frees + lVar8);
    *(undefined8 **)((long)global.threads[0].frees + lVar8) = puVar12;
    sync(1);
    *(undefined1 *)((long)global.threads[0].frees + uVar4 + 0x78) = 0;
  }
  return;
}

