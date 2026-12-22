
int getrlimit(int resource,rlimit *rlim)

{
  rlim_t rVar1;
  int iVar4;
  int *piVar2;
  long lVar3;
  long in_r12;
  byte in_xer_so;
  rlim_t rStack_30;
  rlim_t rStack_28;
  
                    /* Unresolved local var: unsigned long[2] k_rlim@[???]
                       Unresolved local var: int ret@[???] */
  lVar3 = (long)resource;
  rVar1 = in_r12 + 0x18a54;
  syscall(0);
  iVar4 = FUN_01013e78(0,lVar3,0,rlim);
  if (iVar4 != 0) {
    rStack_28 = rVar1;
    piVar2 = __errno_location();
    if (*piVar2 != 0x26) {
      return iVar4;
    }
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      lVar3 = -lVar3;
    }
    rStack_28 = rVar1;
    lVar3 = FUN_01013e78(lVar3,&rStack_30);
    if (lVar3 < 0) {
      return -1;
    }
    rlim->rlim_cur = rStack_30;
    rlim->rlim_max = rVar1;
    if (rStack_30 == 0xffffffffffffffff) {
      rlim->rlim_cur = 0xffffffffffffffff;
    }
    if (rVar1 == 0xffffffffffffffff) {
      rlim->rlim_max = 0xffffffffffffffff;
    }
  }
  return 0;
}

