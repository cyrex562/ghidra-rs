
void __lock(int *l)

{
  bool bVar1;
  int iVar2;
  bool bVar3;
  char cVar4;
  undefined4 in_register_00000018;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  byte in_xer_so;
  char in_RESERVE;
  longlong lVar8;
  
  cVar4 = __libc.need_locks;
                    /* Unresolved local var: int need_locks@[???]
                       Unresolved local var: int current@[???] */
  lVar5 = CONCAT44(in_register_00000018,l);
  bVar1 = __libc.need_locks == '\0';
  if (!bVar1) {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    do {
      uVar6 = (ulonglong)(uint)*l;
      if (uVar6 != 0) break;
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar2 = storeWordConditionalIndexed(0xffffffff80000001,0,lVar5);
        *l = iVar2;
        bVar1 = true;
      }
      bVar3 = !bVar1;
      bVar1 = true;
    } while (bVar3);
    instructionSynchronize();
    if (cVar4 < '\0') {
      __libc.need_locks = '\0';
    }
    if (uVar6 != 0) {
                    /* Unresolved local var: uint i@[???] */
      lVar8 = 10;
      do {
                    /* Unresolved local var: int val@[???] */
        uVar7 = uVar6;
        if ((int)uVar6 < 0) {
          uVar7 = uVar6 + 0x7fffffff;
        }
                    /* Unresolved local var: int old@[???] */
        sync(0);
        while( true ) {
          uVar6 = (ulonglong)(uint)*l;
          bVar1 = uVar6 == (uVar7 & 0xffffffff);
          if (!bVar1) break;
                    /* Unresolved local var: int r@[???] */
          if (in_RESERVE != '\0') {
            iVar2 = storeWordConditionalIndexed(uVar7 + 0x80000001,0,lVar5);
            *l = iVar2;
          }
          if (in_RESERVE != '\0' || bVar1) {
            instructionSynchronize();
            return;
          }
        }
        instructionSynchronize();
        lVar8 = lVar8 + -1;
      } while (lVar8 != 0);
                    /* Unresolved local var: int old@[???] */
      sync(0);
      do {
        uVar6 = (ulonglong)(uint)*l + 1;
                    /* Unresolved local var: int r@[???] */
        if (in_RESERVE != '\0') {
          iVar2 = storeWordConditionalIndexed(uVar6,0,lVar5);
          *l = iVar2;
          bVar1 = true;
        }
        bVar3 = !bVar1;
        bVar1 = true;
      } while (bVar3);
      instructionSynchronize();
      while( true ) {
                    /* Unresolved local var: int val@[???] */
        uVar7 = uVar6;
        if ((int)uVar6 < 0) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???] */
          syscall(0);
          lVar8 = lVar5;
          if ((bool)(in_xer_so & 1)) {
            lVar8 = -lVar5;
          }
          if ((int)lVar8 == -0x26) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???] */
            syscall(0);
          }
          uVar7 = uVar6 + 0x7fffffff;
        }
                    /* Unresolved local var: int old@[???] */
        sync(0);
        uVar6 = (ulonglong)(uint)*l;
        if (uVar6 == (uVar7 & 0xffffffff)) break;
        instructionSynchronize();
      }
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar2 = storeWordConditionalIndexed(uVar7 | 0x80000000,0,lVar5);
        *l = iVar2;
      }
      instructionSynchronize();
    }
  }
  return;
}

