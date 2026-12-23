
/* WARNING: Type propagation algorithm not settling */

long sysconf(int name)

{
  int *piVar1;
  uint uVar2;
  unsigned_long uVar3;
  int iVar4;
  u8 uVar6;
  long lVar5;
  int iVar7;
  uint uVar8;
  int iVar9;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar10;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  u64 uVar11;
  u64 in_stack_fffffe18;
  u64 in_stack_fffffe20;
  u8 local_a8 [128];
  rlimit local_28;
  uint local_18;
  
  local_18 = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  bVar10 = (name == 0xfa) << 1;
  if ((uint)name < 0xfb) {
    uVar8 = (uint)sysconf::values[name];
    if (uVar8 != 0) {
      if (-2 < sysconf::values[name]) {
        return uVar8;
      }
      if ((name == 4) || (name == 1)) {
                    /* Unresolved local var: rlimit lim@[???] */
        getrlimit(uVar8 & 0x3fff,&local_28);
        uVar8 = local_28.rlim_cur._4_4_;
        if (0x7ffffffe < local_28.rlim_cur._4_4_) {
          uVar8 = 0x7fffffff;
        }
        if (local_28.rlim_cur._0_4_ != 0) {
          uVar8 = 0x7fffffff;
        }
        if ((local_28.rlim_cur._4_4_ & local_28.rlim_cur._0_4_) == 0xffffffff) {
          return -1;
        }
        return uVar8;
      }
      uVar2 = uVar8 & 0xff;
      if (uVar2 < 8) {
        if (uVar2 < 4) {
          if (uVar2 == 1) {
            return 0x31069;
          }
          if (uVar2 == 2) {
            return 0x20000;
          }
          if (uVar2 == 3) {
            return 0x8000;
          }
          return uVar8;
        }
        if (uVar2 - 6 < 2) {
          fastMemset(local_a8 + 1,0,0x7f);
          local_a8[0] = 1;
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
          syscall(0);
          iVar7 = 0x80;
          iVar9 = 0;
          iVar4 = 0;
          do {
            uVar6 = local_a8[iVar4];
            if (uVar6 != 0) {
              do {
                uVar6 = uVar6 - 1 & uVar6;
                iVar9 = iVar9 + 1;
              } while (uVar6 != 0);
              local_a8[iVar4] = 0;
            }
            iVar7 = iVar7 + -1;
            iVar4 = iVar4 + 1;
          } while (iVar7 != 0);
          return iVar9;
        }
        if (uVar2 == 4) {
          return __libc.page_size;
        }
        if (uVar2 != 5) {
          return uVar8;
        }
      }
      else {
        if (uVar2 < 0xb) {
          if (1 < uVar2 - 8) {
            if (uVar2 == 10) {
              return 0;
            }
            return uVar8;
          }
          __lsysinfo((sysinfo *)((int)register0x0000000c + -0x1e0));
          uVar11 = __udivdi3(in_stack_fffffe18,in_stack_fffffe20);
          lVar5 = (long)uVar11;
          if (0x7ffffffe < (uVar11 & 0xffffffff)) {
            lVar5 = 0x7fffffff;
          }
          if (uVar11 >> 0x20 == 0) {
            return lVar5;
          }
          return 0x7fffffff;
        }
        if (uVar2 - 0xc < 2) {
          uVar3 = __getauxval(0x33);
          if ((int)uVar3 < 0x1001) {
            uVar3 = 0x1000;
          }
          if ((bool)(bVar10 >> 1 & 1)) {
            return uVar3 + 0x1800;
          }
          return uVar3;
        }
        if (uVar2 != 0xb) {
          return uVar8;
        }
      }
      return 0x7fffffff;
    }
  }
  piVar1 = __errno_location();
  *piVar1 = 0x16;
  return -1;
}

