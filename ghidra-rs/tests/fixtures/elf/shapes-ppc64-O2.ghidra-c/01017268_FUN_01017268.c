
long * FUN_01017268(long param_1,ulong param_2)

{
  atomic_Mutex aVar1;
  undefined1 uVar2;
  long lVar3;
  atomic_Mutex *paVar4;
  ulong uVar5;
  atomic_Mutex *paVar6;
  long *plVar7;
  long *plVar8;
  uint uVar9;
  undefined1 *puVar10;
  ulong uVar11;
  long in_r13;
  ulong uVar12;
  long lVar13;
  long in_LR;
  
  uVar11 = 0x40U - LZCOUNT(param_1 + -1) & 0x7f;
  uVar5 = param_2 & 0x3f;
  if ((param_2 & 0x3f) < uVar11) {
    uVar5 = uVar11;
  }
  uVar11 = uVar5 - 3;
  if (uVar5 < (uVar11 & 0xffffffff)) {
    uVar11 = 0;
  }
  if (0xe < (uVar11 & 0xffffffff)) {
    plVar8 = (long *)FUN_010174b8(param_1,param_2 & 0xffffffff);
    return plVar8;
  }
                    /* Unresolved local var: u32 index@[???]
                       Unresolved local var: u32 cpu_count@[???] */
  uVar12 = (ulong)*(uint *)(in_r13 + -0x7000);
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  uVar5 = uVar12 * 0x100;
  paVar6 = &global.threads[uVar12].mutex;
  paVar4 = paVar6 + in_LR;
  if ((*(ulong *)paVar4 & 0xffffffff) == 0) {
    aVar1 = StoreByteConditionalIndexed(1,0,paVar6);
    *paVar6 = aVar1;
    sync(1);
  }
  else {
    uVar9 = FUN_010170a8();
    do {
                    /* Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
      uVar12 = (uVar12 + 1) -
               (long)(int)((uVar12 + 1 & 0xffffffff) / (ulong)uVar9) * (long)(int)uVar9;
      uVar5 = uVar12 * 0x100 & 0xffffffff00;
      puVar10 = (undefined1 *)((long)global.threads[0].frees + uVar5 + 0x78);
      paVar4 = paVar4 + (long)puVar10;
    } while ((*(ulong *)paVar4 & 0xffffffff) != 0);
    uVar2 = StoreByteConditionalIndexed(1,0,puVar10);
    *puVar10 = uVar2;
    sync(1);
    *(int *)(in_r13 + -0x7000) = (int)uVar12;
  }
                    /* Unresolved local var: usize next_addr@[???]
                       Unresolved local var: u32 cpu_count@[???]
                       Unresolved local var: u32 index@[???]
                       Unresolved local var: usize top_free_ptr@[???] */
  lVar13 = (long)global.threads[0].next_addrs + uVar5;
  lVar3 = (uVar11 & 0xffffffff) * 8;
  plVar8 = (long *)(lVar13 + lVar3 + 0x78);
  plVar7 = (long *)*plVar8;
  if (plVar7 == (long *)0x0) {
    plVar8 = (long *)(lVar13 + lVar3);
    plVar7 = (long *)*plVar8;
    if (((ulong)plVar7 & 0x3ffff) == 0) {
      sync(1);
      *(undefined1 *)((long)global.threads[0].frees + uVar5 + 0x78) = 0;
      uVar9 = FUN_010170a8();
      uVar5 = (ulong)*(uint *)(in_r13 + -0x7000);
      do {
        uVar5 = (uVar5 + 1) -
                (long)(int)((uVar5 + 1 & 0xffffffff) / (ulong)uVar9) * (long)(int)uVar9;
        uVar12 = uVar5 * 0x100 & 0xffffffff00;
        lVar13 = (long)global.threads[0].next_addrs + uVar12;
        puVar10 = (undefined1 *)((long)global.threads[0].frees + uVar12 + 0x78);
        paVar4 = paVar4 + (long)puVar10;
      } while ((*(ulong *)paVar4 & 0xffffffff) != 0);
      uVar2 = StoreByteConditionalIndexed(1,0,puVar10);
      *puVar10 = uVar2;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar5;
      plVar8 = (long *)(lVar13 + lVar3 + 0x78);
      plVar7 = (long *)*plVar8;
      if (plVar7 != (long *)0x0) goto LAB_0101731c;
      plVar8 = (long *)(lVar13 + lVar3);
      plVar7 = (long *)*plVar8;
                    /* Unresolved local var: u8 * slab@[???] */
      if ((((ulong)plVar7 & 0x3ffff) == 0) &&
         (plVar7 = (long *)FUN_010174b8(0x40000,0x12), plVar7 == (long *)0x0)) {
        sync(1);
        *(undefined1 *)((long)global.threads[0].frees + uVar12 + 0x78) = 0;
        return (long *)0x0;
      }
    }
    *plVar8 = (long)plVar7 + (8L << (uVar11 & 0x7f));
  }
  else {
LAB_0101731c:
                    /* Unresolved local var: usize * node@[DW_OP_reg3(r3)] */
    *plVar8 = *plVar7;
  }
  sync(1);
  *(undefined1 *)(lVar13 + 0xf0) = 0;
  return plVar7;
}

