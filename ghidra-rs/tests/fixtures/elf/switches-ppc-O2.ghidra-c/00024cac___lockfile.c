
int __lockfile(FILE_conflict *f)

{
  longlong lVar1;
  uint uVar2;
  uint *puVar3;
  int unaff__r2;
  undefined4 in_register_00000018;
  int iVar6;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar7;
  byte in_xer_so;
  char in_RESERVE;
  
                    /* Unresolved local var: int owner@[???]
                       Unresolved local var: int tid@[???] */
                    /* Unresolved local var: uintptr_t tp@[???] */
  lVar1 = CONCAT44(in_register_00000018,f) + 0x4c;
  puVar3 = (uint *)lVar1;
  uVar7 = (ulonglong)*(uint *)(unaff__r2 + -0x7060);
  iVar6 = 0;
  if (((ulonglong)*puVar3 & 0xbfffffff) != uVar7) {
                    /* Unresolved local var: int old@[???] */
    sync(0);
    if (*puVar3 == 0) {
                    /* Unresolved local var: int r@[???] */
      if (in_RESERVE != '\0') {
        uVar2 = storeWordConditionalIndexed(uVar7,0,lVar1);
        *puVar3 = uVar2;
      }
      instructionSynchronize();
    }
    else {
      instructionSynchronize();
      while( true ) {
                    /* Unresolved local var: int old@[???] */
        sync(0);
        uVar4 = (ulonglong)*puVar3;
        if (uVar4 == 0) break;
        instructionSynchronize();
        if ((*puVar3 & 0x40000000) == 0) {
                    /* Unresolved local var: int old@[???] */
          sync(0);
          if (*puVar3 == uVar4) {
                    /* Unresolved local var: int r@[???] */
            if (in_RESERVE != '\0') {
              uVar2 = storeWordConditionalIndexed(uVar4 | 0x40000000,0,lVar1);
              *puVar3 = uVar2;
            }
            instructionSynchronize();
            goto LAB_00024d6c;
          }
          instructionSynchronize();
        }
        else {
LAB_00024d6c:
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???] */
          syscall(0);
          lVar5 = lVar1;
          if ((bool)(in_xer_so & 1)) {
            lVar5 = -lVar1;
          }
          if ((int)lVar5 == -0x26) {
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
        uVar2 = storeWordConditionalIndexed(uVar7 | 0x40000000,0,lVar1);
        *puVar3 = uVar2;
      }
      instructionSynchronize();
    }
    iVar6 = 1;
  }
  return iVar6;
}

