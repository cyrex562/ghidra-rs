
void __unlockfile(FILE *f)

{
  uint uVar1;
  int iVar2;
  bool bVar3;
  int *piVar4;
  byte in_xer_so;
  char in_RESERVE;
  byte in_cr0;
  
  piVar4 = &f->lock;
                    /* Unresolved local var: int old@[???] */
  sync(0);
  do {
    uVar1 = *piVar4;
                    /* Unresolved local var: int r@[???] */
    if (in_RESERVE != '\0') {
      iVar2 = storeWordConditionalIndexed(0,0,piVar4);
      *piVar4 = iVar2;
      in_cr0 = 2;
    }
    bVar3 = (in_cr0 & 2) == 0;
    in_cr0 = bVar3 << 1;
  } while (bVar3);
  instructionSynchronize();
  if ((uVar1 & 0x40000000) != 0) {
                    /* Unresolved local var: long r3@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      piVar4 = (int *)-(long)piVar4;
    }
    if (piVar4 == (int *)0xffffffffffffffda) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r3@[???] */
      syscall(0);
    }
  }
  return;
}

