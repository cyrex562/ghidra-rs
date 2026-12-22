
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

u32 _heap_SmpAllocator_getCpuCount(void)

{
  bool bVar1;
  int iVar2;
  ulong uVar3;
  int *piVar4;
  ulong uVar5;
  char in_RESERVE;
  byte in_cr5;
  cpu_set_t local_c0;
  
                    /* local function entry for global function heap.SmpAllocator.getCpuCount at
                       {@address 010170e0} */
  uVar3 = (ulong)(uint)global.threads[0].next_addrs[1];
  if ((ulong)(uint)global.threads[0].next_addrs[1] == 0) {
                    /* Unresolved local var: usize[16] cpu_set@[???]
                       Unresolved local var: usize[16] set@[???] */
    iVar2 = _sched_getaffinity(0,0x80,&local_c0);
    local_c0.__bits[1] = (unsigned_long)&TOC_BASE;
    if ((iVar2 == -1) && (piVar4 = __errno_location(), *piVar4 != 0)) {
      uVar5 = 0x80;
    }
    else {
                    /* Unresolved local var: usize x@[???] */
      uVar3 = POPCOUNT(local_c0.__bits[0]) + 7 + POPCOUNT(local_c0.__bits[2]) +
              POPCOUNT(local_c0.__bits[3]) + POPCOUNT(local_c0.__bits[4]) +
              POPCOUNT(local_c0.__bits[5]) + POPCOUNT(local_c0.__bits[6]) +
              POPCOUNT(local_c0.__bits[7]) + POPCOUNT(local_c0.__bits[8]) +
              POPCOUNT(local_c0.__bits[9]) + POPCOUNT(local_c0.__bits[10]) +
              POPCOUNT(local_c0.__bits[0xb]) + POPCOUNT(local_c0.__bits[0xc]) +
              POPCOUNT(local_c0.__bits[0xd]) + POPCOUNT(local_c0.__bits[0xe]) +
              POPCOUNT(local_c0.__bits[0xf]) & 0x3ff;
      uVar5 = 0x80;
      if (uVar3 < 0x80) {
        uVar5 = uVar3;
      }
    }
    bVar1 = (in_cr5 >> 3 & 1) == (in_cr5 >> 3 & 1);
    uVar3 = (ulong)(uint)global.threads[0].next_addrs[1];
    if (uVar3 == 0) {
      if (in_RESERVE != '\0') {
        global.threads[0].next_addrs[1]._0_4_ = storeWordConditionalIndexed(uVar5,0x1030e08,0x8000);
      }
    }
    else {
      bVar1 = false;
    }
    if (bVar1) {
      uVar3 = uVar5;
    }
  }
  return (u32)uVar3;
}

