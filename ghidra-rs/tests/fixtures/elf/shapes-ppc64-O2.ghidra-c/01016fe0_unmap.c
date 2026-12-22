
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void unmap(void)

{
  ulong uVar1;
  int iVar2;
  ulong uVar3;
  long in_r12;
  
                    /* Unresolved local var: usize page_aligned_len@[???]
                       Unresolved local var: usize size@[???] */
  if (*(long *)(in_r12 + 0x2a1a8) == 0) {
    uVar1 = FUN_01017844(0x1e);
    uVar3 = uVar1 & ~((long)uVar1 >> 0x3f);
    if ((long)uVar1 < 1) {
      uVar3 = 0x40000;
    }
    *(ulong *)(in_r12 + 0x2a1a8) = uVar3;
  }
  iVar2 = FUN_01017d10();
  if (iVar2 == -1) {
    __errno_location();
  }
  return;
}

