
/* WARNING: Removing unreachable block (ram,0x01017694) */

____u8 _heap_PageAllocator_map(usize n,mem_Alignment alignment)

{
  usize uVar1;
  int iVar2;
  long lVar3;
  void *pvVar4;
  long lVar5;
  ulong uVar6;
  size_t len;
  ulong uVar7;
  ____u8 puVar8;
  
                    /* local function entry for global function heap.PageAllocator.map at
                       {@address 010174f0} */
                    /* Unresolved local var: usize size@[???] */
  uVar1 = global.threads[0].frees[5];
  if (global.threads[0].frees[3] == 0) {
    uVar6 = _sysconf(0x1e);
    global.threads[0].frees[3] = uVar6 & ~((long)uVar6 >> 0x3f);
    uVar1 = global.threads[0].frees[5];
    if ((long)uVar6 < 1) {
      global.threads[0].frees[3] = 0x40000;
    }
  }
  if (~global.threads[0].frees[3] <= n) {
    global.threads[0].frees[5] = uVar1;
    return (____u8)0x0;
  }
  lVar5 = 0;
                    /* Unresolved local var: anyopaque * rc@[???] */
  uVar7 = 1L << ((ulong)alignment & 0x3f);
  lVar3 = uVar7 - global.threads[0].frees[3];
                    /* Unresolved local var: ?[*]align(4096)_u8 maybe_unaligned_hint@[???] */
  uVar6 = (n + global.threads[0].frees[3]) - 1 & -global.threads[0].frees[3];
  if (uVar7 < global.threads[0].frees[3]) {
    lVar3 = 0;
  }
  pvVar4 = (void *)((uVar1 - uVar6 & -uVar7) - lVar3);
  if (uVar1 == 0) {
    pvVar4 = (void *)0x0;
  }
  global.threads[0].frees[5] = uVar1;
  pvVar4 = _mmap(pvVar4,uVar6 + lVar3,3,0x22,-1,0);
  if (pvVar4 == (void *)0xffffffffffffffff) {
    __errno_location();
    return (____u8)0x0;
  }
                    /* Unresolved local var: usize addr@[???]
                       Unresolved local var: struct_{_usize,_u1_} ov@[???]
                       Unresolved local var: usize delta@[???] */
  if (0xc < ((ulong)alignment & 0x3f)) {
    puVar8 = (____u8)0x0;
    if (CARRY8((ulong)pvVar4,uVar7 - 1)) goto LAB_01017624;
    lVar5 = ((long)pvVar4 + (uVar7 - 1) & -uVar7) - (long)pvVar4;
  }
  puVar8 = (____u8)((long)pvVar4 + lVar5);
LAB_01017624:
  len = (long)puVar8 - (long)pvVar4;
  if ((len != 0) && (iVar2 = _munmap(pvVar4,len), iVar2 == -1)) {
    __errno_location();
  }
  uVar7 = (uVar6 + lVar3) - len;
  if ((uVar6 < uVar7) && (iVar2 = _munmap(puVar8 + uVar6,uVar7 - uVar6), iVar2 == -1)) {
    __errno_location();
  }
                    /* Unresolved local var: u8 * new_hint@[DW_OP_reg30(r30)] */
  if (global.threads[0].frees[5] == uVar1) {
    global.threads[0].frees[5] = storeDoubleWordConditionalIndexed(puVar8,0,0x1038ea0);
  }
  return puVar8;
}

