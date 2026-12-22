
/* WARNING: Removing unreachable block (ram,0x01017bfc) */

int _getrlimit(int resource,rlimit *rlim)

{
  ulong uVar1;
  int *piVar2;
  unsigned_long r;
  long lVar3;
  byte in_xer_so;
  rlim_t local_30;
  
                    /* local function entry for global function getrlimit at {@address 01017b34} */
  r = (unsigned_long)resource;
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r5@[???]
                       Unresolved local var: long r6@[???]
                       Unresolved local var: long r4@[???] */
  syscall(0);
  uVar1 = ___syscall_ret(0);
  if ((uVar1 & 0xffffffff) != 0) {
    piVar2 = __errno_location();
    if (*piVar2 != 0x26) {
      return (int)uVar1;
    }
                    /* Unresolved local var: long r4@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???] */
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      r = -r;
    }
    lVar3 = ___syscall_ret(r);
    if (lVar3 < 0) {
      return -1;
    }
    rlim->rlim_cur = local_30;
    rlim->rlim_max = (rlim_t)&TOC_BASE;
    if (local_30 == 0xffffffffffffffff) {
      rlim->rlim_cur = 0xffffffffffffffff;
    }
  }
  return 0;
}

