
/* WARNING: Removing unreachable block (ram,0x01017bbc) */

long FUN_01017afc(long param_1,long *param_2)

{
  int iVar3;
  int *piVar1;
  long lVar2;
  byte in_xer_so;
  long local_30;
  undefined1 *local_28;
  
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r4@[???] */
  syscall(0);
  iVar3 = FUN_01013e78(0,param_1,0,param_2);
  local_28 = &_TOC_;
  if (iVar3 != 0) {
    piVar1 = __errno_location();
    local_28 = &_TOC_;
    if (*piVar1 != 0x26) goto LAB_01017bc8;
                    /* Unresolved local var: long r4@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      param_1 = -param_1;
    }
    lVar2 = FUN_01013e78(param_1,&local_30);
    if (lVar2 < 0) {
      iVar3 = -1;
      goto LAB_01017bc8;
    }
    *param_2 = local_30;
    param_2[1] = (long)&_TOC_;
    if (local_30 == -1) {
      *param_2 = -1;
    }
  }
  iVar3 = 0;
LAB_01017bc8:
  return (long)iVar3;
}

