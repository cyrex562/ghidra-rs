
void __unlockfile(FILE_conflict *f)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  undefined4 in_register_00000018;
  longlong lVar4;
  byte in_xer_so;
  char in_RESERVE;
  byte in_cr0;
  
  lVar4 = CONCAT44(in_register_00000018,f) + 0x4c;
                    /* Unresolved local var: int old@[???] */
  sync(0);
  do {
    uVar1 = *(uint *)lVar4;
                    /* Unresolved local var: int r@[???] */
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed(0,0,lVar4);
      *(uint *)lVar4 = uVar2;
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
      lVar4 = -lVar4;
    }
    if ((int)lVar4 == -0x26) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r3@[???] */
      syscall(0);
    }
  }
  return;
}

