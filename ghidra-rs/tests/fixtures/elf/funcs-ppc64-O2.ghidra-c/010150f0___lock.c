
void __lock(int *l)

{
  bool bVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  bool bVar5;
  ulong uVar6;
  int *piVar7;
  long in_r12;
  ulong uVar8;
  byte in_xer_so;
  char in_RESERVE;
  long lVar9;
  
                    /* Unresolved local var: int need_locks@[???]
                       Unresolved local var: int current@[???] */
  cVar2 = *(char *)(in_r12 + 0x20b6b);
  if (cVar2 != '\0') {
    sync(0);
    uVar3 = *l;
    uVar6 = (ulong)uVar3;
    if ((uVar6 == 0) && (in_RESERVE != '\0')) {
      iVar4 = storeWordConditionalIndexed(0xffffffff80000001,0,l);
      *l = iVar4;
    }
    instructionSynchronize();
    if (cVar2 < '\0') {
      *(undefined1 *)(in_r12 + 0x20b6b) = 0;
    }
    if (uVar3 != 0) {
      lVar9 = 10;
      do {
        sync(0);
        uVar8 = uVar6;
        if ((int)uVar6 < 0) {
          uVar8 = uVar6 + 0x7fffffff;
        }
        while( true ) {
          uVar6 = (ulong)(uint)*l;
          bVar1 = uVar6 == (uVar8 & 0xffffffff);
          if (!bVar1) break;
          if (in_RESERVE != '\0') {
            iVar4 = storeWordConditionalIndexed(uVar8 + 0x80000001,0,l);
            *l = iVar4;
          }
          if (in_RESERVE != '\0' || bVar1) {
            instructionSynchronize();
            return;
          }
        }
        instructionSynchronize();
        lVar9 = lVar9 + -1;
      } while (lVar9 != 0);
      sync(0);
      do {
        uVar6 = (ulong)(uint)*l + 1;
        if (in_RESERVE != '\0') {
          iVar4 = storeWordConditionalIndexed(uVar6,0,l);
          *l = iVar4;
          bVar1 = true;
        }
        bVar5 = !bVar1;
        bVar1 = true;
      } while (bVar5);
      instructionSynchronize();
      while( true ) {
        uVar8 = uVar6;
        if ((int)uVar6 < 0) {
          syscall(0);
          piVar7 = l;
          if ((bool)(in_xer_so & 1)) {
            piVar7 = (int *)-(long)l;
          }
          if (piVar7 == (int *)0xffffffffffffffda) {
            syscall(0);
          }
          uVar8 = uVar6 + 0x7fffffff;
        }
        sync(0);
        uVar6 = (ulong)(uint)*l;
        if (uVar6 == (uVar8 & 0xffffffff)) break;
        instructionSynchronize();
      }
      if (in_RESERVE != '\0') {
        iVar4 = storeWordConditionalIndexed(uVar8 | 0x80000000,0,l);
        *l = iVar4;
      }
      instructionSynchronize();
    }
  }
  return;
}

