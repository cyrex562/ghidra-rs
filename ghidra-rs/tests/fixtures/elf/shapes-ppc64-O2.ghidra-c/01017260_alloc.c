
____u8 alloc(usize len,mem_Alignment alignment)

{
  undefined1 uVar1;
  long lVar2;
  ulong *puVar3;
  undefined1 *puVar4;
  ____u8 puVar5;
  uint uVar6;
  long *plVar7;
  ulong uVar8;
  long in_r12;
  long in_r13;
  ulong uVar9;
  undefined8 *puVar10;
  long lVar11;
  long lVar12;
  long in_LR;
  
                    /* Unresolved local var: usize class@[???]
                       Unresolved local var: usize slot_size@[???]
                       Unresolved local var: u8 search_count@[???]
                       Unresolved local var: heap.SmpAllocator.Thread * t@[???] */
  uVar8 = 0x40U - LZCOUNT(len - 1) & 0x7f;
  uVar9 = (ulong)alignment & 0x3f;
  if (((ulong)alignment & 0x3f) < uVar8) {
    uVar9 = uVar8;
  }
  uVar8 = uVar9 - 3;
  if (uVar9 < (uVar8 & 0xffffffff)) {
    uVar8 = 0;
  }
  if (0xe < (uVar8 & 0xffffffff)) {
    puVar5 = (____u8)FUN_010174b8(len,alignment);
    return puVar5;
  }
  uVar9 = (ulong)*(uint *)(in_r13 + -0x7000);
  lVar11 = in_r12 + 0x21ea0;
  lVar12 = lVar11 + uVar9 * 0x100;
  puVar4 = (undefined1 *)(lVar12 + 0xf0);
  puVar3 = (ulong *)(puVar4 + in_LR);
  if ((*puVar3 & 0xffffffff) == 0) {
    uVar1 = StoreByteConditionalIndexed(1,0,puVar4);
    *puVar4 = uVar1;
    sync(1);
  }
  else {
    uVar6 = FUN_010170a8();
    do {
      uVar9 = (uVar9 + 1) - (long)(int)((uVar9 + 1 & 0xffffffff) / (ulong)uVar6) * (long)(int)uVar6;
      lVar12 = lVar11 + (uVar9 * 0x100 & 0xffffffff00);
      puVar4 = (undefined1 *)(lVar12 + 0xf0);
      puVar3 = (ulong *)((long)puVar3 + (long)puVar4);
    } while ((*puVar3 & 0xffffffff) != 0);
    uVar1 = StoreByteConditionalIndexed(1,0,puVar4);
    *puVar4 = uVar1;
    sync(1);
    *(int *)(in_r13 + -0x7000) = (int)uVar9;
  }
  lVar2 = (uVar8 & 0xffffffff) * 8;
  plVar7 = (long *)(lVar12 + lVar2 + 0x78);
  puVar5 = (____u8)*plVar7;
  if (puVar5 == (____u8)0x0) {
    puVar10 = (undefined8 *)(lVar12 + lVar2);
    puVar5 = (____u8)*puVar10;
    if (((ulong)puVar5 & 0x3ffff) == 0) {
      sync(1);
      *(undefined1 *)(lVar12 + 0xf0) = 0;
      uVar6 = FUN_010170a8();
      uVar9 = (ulong)*(uint *)(in_r13 + -0x7000);
      do {
        uVar9 = (uVar9 + 1) -
                (long)(int)((uVar9 + 1 & 0xffffffff) / (ulong)uVar6) * (long)(int)uVar6;
        lVar12 = lVar11 + (uVar9 * 0x100 & 0xffffffff00);
        puVar4 = (undefined1 *)(lVar12 + 0xf0);
        puVar3 = (ulong *)((long)puVar3 + (long)puVar4);
      } while ((*puVar3 & 0xffffffff) != 0);
      uVar1 = StoreByteConditionalIndexed(1,0,puVar4);
      *puVar4 = uVar1;
      sync(1);
      *(int *)(in_r13 + -0x7000) = (int)uVar9;
      plVar7 = (long *)(lVar12 + lVar2 + 0x78);
      puVar5 = (____u8)*plVar7;
      if (puVar5 != (____u8)0x0) goto LAB_0101731c;
      puVar10 = (undefined8 *)(lVar12 + lVar2);
      puVar5 = (____u8)*puVar10;
      if ((((ulong)puVar5 & 0x3ffff) == 0) &&
         (puVar5 = (____u8)FUN_010174b8(0x40000,0x12), puVar5 == (____u8)0x0)) {
        sync(1);
        *(undefined1 *)(lVar12 + 0xf0) = 0;
        return (____u8)0x0;
      }
    }
    *puVar10 = puVar5 + (8L << (uVar8 & 0x7f));
  }
  else {
LAB_0101731c:
    *plVar7 = *(long *)puVar5;
  }
  sync(1);
  *(undefined1 *)(lVar12 + 0xf0) = 0;
  return puVar5;
}

