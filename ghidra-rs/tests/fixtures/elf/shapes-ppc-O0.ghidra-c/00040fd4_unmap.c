
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void unmap(void)

{
  void *in__r3;
  uint uVar1;
  int iVar2;
  int in__r4;
  
                    /* Unresolved local var: usize page_aligned_len@[???]
                       Unresolved local var: usize size@[???] */
  if (cached_result.raw == 0) {
    uVar1 = sysconf(0x1e);
    cached_result.raw = 0x40000;
    if (0 < (int)uVar1) {
      cached_result.raw = uVar1 & ~((int)uVar1 >> 0x1f);
    }
  }
  iVar2 = __munmap(in__r3,(in__r4 + cached_result.raw) - 1 & -cached_result.raw);
  if (iVar2 == -1) {
    __errno_location();
  }
  return;
}

