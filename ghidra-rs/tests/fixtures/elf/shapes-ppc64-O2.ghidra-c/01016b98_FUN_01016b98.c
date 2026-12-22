
void FUN_01016b98(uint *param_1)

{
  bool bVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  long unaff_r2;
  ulong uVar6;
  uint *puVar7;
  ulong uVar8;
  byte in_xer_so;
  char in_RESERVE;
  long lVar9;
  
  cVar2 = *(char *)(unaff_r2 + 0x86e3);
  if (cVar2 != '\0') {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    uVar3 = *param_1;
    uVar6 = (ulong)uVar3;
                    /* Unresolved local var: int r@[???] */
    if ((uVar6 == 0) && (in_RESERVE != '\0')) {
      uVar4 = storeWordConditionalIndexed(0xffffffff80000001,0,param_1);
      *param_1 = uVar4;
    }
    instructionSynchronize();
    if (cVar2 < '\0') {
      *(undefined1 *)(unaff_r2 + 0x86e3) = 0;
    }
    if (uVar3 != 0) {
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
          uVar6 = (ulong)*param_1;
          bVar1 = uVar6 == (uVar8 & 0xffffffff);
          if (!bVar1) break;
                    /* Unresolved local var: int r@[???] */
          if (in_RESERVE != '\0') {
            uVar3 = storeWordConditionalIndexed(uVar8 + 0x80000001,0,param_1);
            *param_1 = uVar3;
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
        uVar6 = (ulong)*param_1 + 1;
                    /* Unresolved local var: int r@[???] */
        if (in_RESERVE != '\0') {
          uVar3 = storeWordConditionalIndexed(uVar6,0,param_1);
          *param_1 = uVar3;
          bVar1 = true;
        }
        bVar5 = !bVar1;
        bVar1 = true;
      } while (bVar5);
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
          puVar7 = param_1;
          if ((bool)(in_xer_so & 1)) {
            puVar7 = (uint *)-(long)param_1;
          }
          if (puVar7 == (uint *)0xffffffffffffffda) {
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
        uVar6 = (ulong)*param_1;
        if (uVar6 == (uVar8 & 0xffffffff)) break;
        instructionSynchronize();
      }
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        uVar3 = storeWordConditionalIndexed(uVar8 | 0x80000000,0,param_1);
        *param_1 = uVar3;
      }
      instructionSynchronize();
    }
  }
  return;
}

