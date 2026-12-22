
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void _heap_PageAllocator_unmap(void)

{
  int iVar1;
  void *in_r3;
  ulong uVar2;
  long in_r4;
  
                    /* local function entry for global function heap.PageAllocator.unmap at
                       {@address 01017020} */
                    /* Unresolved local var: usize page_aligned_len@[???]
                       Unresolved local var: usize size@[???] */
  if (global.threads[0].frees[3] == 0) {
    uVar2 = _sysconf(0x1e);
    global.threads[0].frees[3] = uVar2 & ~((long)uVar2 >> 0x3f);
    if ((long)uVar2 < 1) {
      global.threads[0].frees[3] = 0x40000;
    }
  }
  iVar1 = _munmap(in_r3,(in_r4 + global.threads[0].frees[3]) - 1 & -global.threads[0].frees[3]);
  if (iVar1 == -1) {
    __errno_location();
  }
  return;
}

