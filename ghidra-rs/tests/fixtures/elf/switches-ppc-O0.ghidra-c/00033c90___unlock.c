
void __unlock(int *l)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  bool bVar4;
  undefined4 in_register_00000018;
  longlong lVar5;
  byte in_xer_so;
  char in_RESERVE;
  
  lVar5 = CONCAT44(in_register_00000018,l);
  bVar1 = *l == 0;
  if (*l < 0) {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    do {
      uVar2 = *l;
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        iVar3 = storeWordConditionalIndexed((ulonglong)uVar2 + 0x7fffffff,0,lVar5);
        *l = iVar3;
        bVar1 = true;
      }
      bVar4 = !bVar1;
      bVar1 = true;
    } while (bVar4);
    instructionSynchronize();
    if ((ulonglong)uVar2 != 0x80000001) {
                    /* Unresolved local var: long r3@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        lVar5 = -lVar5;
      }
      if ((int)lVar5 == -0x26) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r3@[???] */
        syscall(0);
      }
    }
  }
  return;
}

