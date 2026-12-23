
void ___lock(int *l)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  bool bVar4;
  char cVar5;
  ulong uVar6;
  int *piVar7;
  ulong uVar8;
  byte in_xer_so;
  char in_RESERVE;
  long lVar9;
  
                    /* local function entry for global function __lock at {@address 01015520} */
  cVar5 = DAT_0102dffb;
  if (DAT_0102dffb != '\0') {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    uVar2 = *l;
    uVar6 = (ulong)uVar2;
                    /* Unresolved local var: int r@[???] */
    if ((uVar6 == 0) && (in_RESERVE != '\0')) {
      iVar3 = storeWordConditionalIndexed(0xffffffff80000001,0,l);
      *l = iVar3;
    }
    instructionSynchronize();
    if (cVar5 < '\0') {
      DAT_0102dffb = '\0';
    }
    if (uVar2 != 0) {
                    /* Unresolved local var: uint i@[???] */
      lVar9 = 10;
      do {
                    /* Unresolved local var: int val@[???] */
                    /* Unresolved local var: int old@[???] */
        sync(0);
        uVar8 = uVar6;
        if ((int)uVar6 < 0) {
          uVar8 = uVar6 + 0x7fffffff;
        }
        while( true ) {
          uVar6 = (ulong)(uint)*l;
          bVar1 = uVar6 == (uVar8 & 0xffffffff);
          if (!bVar1) break;
                    /* Unresolved local var: int r@[???] */
          if (in_RESERVE != '\0') {
            iVar3 = storeWordConditionalIndexed(uVar8 + 0x80000001,0,l);
            *l = iVar3;
          }
          if (in_RESERVE != '\0' || bVar1) {
            instructionSynchronize();
            return;
          }
        }
        instructionSynchronize();
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
                    /* Unresolved local var: int old@[???] */
      sync(0);
      do {
        uVar6 = (ulong)(uint)*l + 1;
                    /* Unresolved local var: int r@[???] */
        if (in_RESERVE != '\0') {
          iVar3 = storeWordConditionalIndexed(uVar6,0,l);
          *l = iVar3;
          bVar1 = true;
        }
        bVar4 = !bVar1;
        bVar1 = true;
      } while (bVar4);
      instructionSynchronize();
      while( true ) {
                    /* Unresolved local var: int val@[???] */
        uVar8 = uVar6;
        if ((int)uVar6 < 0) {
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r6@[???] */
          syscall(0);
          piVar7 = l;
          if ((bool)(in_xer_so & 1)) {
            piVar7 = (int *)-(long)l;
          }
          if (piVar7 == (int *)0xffffffffffffffda) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???] */
            syscall(0);
          }
          uVar8 = uVar6 + 0x7fffffff;
        }
                    /* Unresolved local var: int old@[???] */
        sync(0);
        uVar6 = (ulong)(uint)*l;
        if (uVar6 == (uVar8 & 0xffffffff)) break;
        instructionSynchronize();
      }
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar3 = storeWordConditionalIndexed(uVar8 | 0x80000000,0,l);
        *l = iVar3;
      }
      instructionSynchronize();
    }
  }
  return;
}

