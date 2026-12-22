
int __lockfile(FILE *f)

{
  int *piVar1;
  int iVar4;
  ulong uVar2;
  int *piVar3;
  ulong uVar5;
  long in_r13;
  byte in_xer_so;
  char in_RESERVE;
  
  piVar1 = &f->lock;
                    /* Unresolved local var: int owner@[???]
                       Unresolved local var: int tid@[???] */
                    /* Unresolved local var: uintptr_t tp@[???] */
  uVar5 = (ulong)*(uint *)(in_r13 + -0x70a8);
  iVar4 = 0;
  if (((ulong)(uint)*piVar1 & 0xbfffffff) != uVar5) {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    if (*piVar1 == 0) {
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar4 = storeWordConditionalIndexed(uVar5,0,piVar1);
        *piVar1 = iVar4;
      }
      instructionSynchronize();
    }
    else {
      instructionSynchronize();
      while( true ) {
                    /* Unresolved local var: int old@[???] */
        sync(0);
        uVar2 = (ulong)(uint)*piVar1;
        if (uVar2 == 0) break;
        instructionSynchronize();
        if ((*piVar1 & 0x40000000U) == 0) {
                    /* Unresolved local var: int old@[???] */
          sync(0);
          if ((uint)*piVar1 == uVar2) {
                    /* Unresolved local var: int r@[???] */
            if (in_RESERVE != '\0') {
              iVar4 = storeWordConditionalIndexed(uVar2 | 0x40000000,0,piVar1);
              *piVar1 = iVar4;
            }
            instructionSynchronize();
            goto LAB_01014a08;
          }
          instructionSynchronize();
        }
        else {
LAB_01014a08:
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r6@[???] */
          syscall(0);
          piVar3 = piVar1;
          if ((bool)(in_xer_so & 1)) {
            piVar3 = (int *)-(long)piVar1;
          }
          if (piVar3 == (int *)0xffffffffffffffda) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???] */
            syscall(0);
          }
        }
      }
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar4 = storeWordConditionalIndexed(uVar5 | 0x40000000,0,piVar1);
        *piVar1 = iVar4;
      }
      instructionSynchronize();
    }
    iVar4 = 1;
  }
  return iVar4;
}

