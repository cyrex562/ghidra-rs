
ulong FUN_01017844(uint param_1)

{
  short sVar1;
  int iVar2;
  uint uVar3;
  ulong uVar4;
  int *piVar5;
  ulong uVar6;
  int iVar7;
  byte bVar8;
  long lVar9;
  long lVar10;
  undefined1 auStack_218 [32];
  long local_1f8;
  long local_1f0;
  long local_1e0;
  uint local_1b0;
  byte local_a8;
  u8 auStack_a7 [127];
  ulong local_28 [2];
  
  if ((param_1 < 0xfb) && (sVar1 = sysconf::values[param_1], sVar1 != 0)) {
    uVar4 = (ulong)sVar1;
    if (sVar1 < -1) {
      if ((param_1 == 4) || (param_1 == 1)) {
                    /* Unresolved local var: rlimit lim@[???] */
        FUN_01017afc((int)sVar1 & 0x3fff,local_28);
        uVar4 = 0x7fffffffffffffff;
        if (local_28[0] < 0x7fffffffffffffff) {
          uVar4 = local_28[0];
        }
        if (local_28[0] == 0xffffffffffffffff) {
          uVar4 = 0xffffffffffffffff;
        }
      }
      else {
        uVar3 = (int)sVar1 & 0xff;
        if (uVar3 < 8) {
          if (uVar3 < 4) {
            if (uVar3 == 1) {
              return 0x31069;
            }
            if (uVar3 == 2) {
              return 0x20000;
            }
            if (uVar3 == 3) {
              return 0x8000;
            }
            return uVar4;
          }
          if (uVar3 - 6 < 2) {
            lVar10 = 0;
            fastMemset(auStack_a7,0,0x7f);
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
            local_a8 = 1;
            syscall(0);
            iVar7 = 0;
            do {
              bVar8 = auStack_a7[lVar10 + -1];
              if (bVar8 != 0) {
                iVar2 = POPCOUNT((uint)bVar8);
                iVar7 = iVar7 + iVar2;
                lVar9 = (ulong)(iVar2 - (iVar2 == 0 ^ 1)) + 1;
                do {
                  bVar8 = bVar8 - 1 & bVar8;
                  lVar9 = lVar9 + -1;
                } while (lVar9 != 0);
                auStack_a7[lVar10 + -1] = bVar8;
              }
              lVar10 = lVar10 + 1;
            } while (lVar10 != 0x80);
            return (long)iVar7;
          }
          if (uVar3 == 4) {
            return __libc.page_size;
          }
          if (uVar3 != 5) {
            return uVar4;
          }
        }
        else {
          if (uVar3 < 0xb) {
            if (1 < uVar3 - 8) {
              if (uVar3 == 10) {
                return 0;
              }
              return uVar4;
            }
            FUN_01017c08(auStack_218);
            uVar4 = 1;
            if (1 < (ulong)local_1b0) {
              uVar4 = (ulong)local_1b0;
            }
            lVar10 = local_1e0 + local_1f0;
            if (param_1 == 0x55) {
              lVar10 = local_1f8;
            }
            uVar4 = (lVar10 * uVar4) / __libc.page_size;
            if (uVar4 < 0x7fffffffffffffff) {
              return uVar4;
            }
            return 0x7fffffffffffffff;
          }
          if (uVar3 - 0xc < 2) {
            uVar6 = FUN_01017c60(0x33);
            uVar4 = 0x1000;
            if (0x1000 < (long)uVar6) {
              uVar4 = uVar6;
            }
            if (param_1 == 0xfa) {
              return uVar4 + 0x1800;
            }
            return uVar4;
          }
          if (uVar3 != 0xb) {
            return uVar4;
          }
        }
        uVar4 = 0x7fffffff;
      }
    }
  }
  else {
    piVar5 = __errno_location();
    *piVar5 = 0x16;
    uVar4 = 0xffffffffffffffff;
  }
  return uVar4;
}

