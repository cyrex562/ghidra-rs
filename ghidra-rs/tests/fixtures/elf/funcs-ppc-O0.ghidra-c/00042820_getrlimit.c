
int getrlimit(int resource,rlimit *rlim)

{
  long lVar1;
  int *piVar2;
  long lVar3;
  undefined4 uVar4;
  uint uVar5;
  byte in_xer_so;
  uint local_1c;
  uint local_18;
  
                    /* Unresolved local var: unsigned long[2] k_rlim@[???]
                       Unresolved local var: int ret@[???] */
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
  syscall(0);
  lVar1 = __syscall_ret(0);
  lVar3 = 0;
  if (lVar1 != 0) {
    piVar2 = __errno_location();
    lVar3 = lVar1;
    if (*piVar2 == 0x26) {
                    /* Unresolved local var: long r4@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        resource = -resource;
      }
      lVar3 = __syscall_ret(resource);
      if (lVar3 < 0) {
        lVar3 = -1;
      }
      else {
        uVar4 = 0xffffffff;
        if ((ulonglong)local_1c != 0xffffffffffffffff) {
          uVar4 = 0;
        }
        uVar5 = 0xffffffff;
        if ((ulonglong)local_1c != 0xffffffffffffffff) {
          uVar5 = local_1c;
        }
        *(uint *)((int)&rlim->rlim_cur + 4) = uVar5;
        *(undefined4 *)&rlim->rlim_cur = uVar4;
        uVar4 = 0xffffffff;
        uVar5 = 0xffffffff;
        if ((ulonglong)local_18 != 0xffffffffffffffff) {
          uVar4 = 0;
          uVar5 = local_18;
        }
        *(uint *)((int)&rlim->rlim_max + 4) = uVar5;
        *(undefined4 *)&rlim->rlim_max = uVar4;
        if (local_1c == 0xffffffff) {
          *(undefined4 *)((int)&rlim->rlim_cur + 4) = 0xffffffff;
          *(undefined4 *)&rlim->rlim_cur = 0xffffffff;
        }
        lVar3 = 0;
        if (local_18 == 0xffffffff) {
          *(undefined4 *)((int)&rlim->rlim_max + 4) = 0xffffffff;
          *(undefined4 *)&rlim->rlim_max = 0xffffffff;
        }
      }
    }
  }
  return lVar3;
}

