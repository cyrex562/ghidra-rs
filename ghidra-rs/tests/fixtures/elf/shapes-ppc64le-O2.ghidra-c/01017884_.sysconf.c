
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long _sysconf(int name)

{
  short sVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;
  int *piVar6;
  unsigned_long uVar7;
  unsigned_long uVar8;
  byte bVar9;
  long lVar10;
  long lVar11;
  sysinfo sStack_218;
  byte local_a8;
  u8 auStack_a7 [127];
  rlimit local_28;
  
                    /* local function entry for global function sysconf at {@address 0101787c} */
  if (((uint)name < 0xfb) && (sVar1 = *(short *)((ulong)(uint)name * 2 + 0xff8d74), sVar1 != 0)) {
    uVar5 = (ulong)sVar1;
    if (sVar1 < -1) {
      if ((name == 4) || (name == 1)) {
                    /* Unresolved local var: rlimit lim@[???] */
        _getrlimit((int)sVar1 & 0x3fff,&local_28);
        uVar5 = 0x7fffffffffffffff;
        if (local_28.rlim_cur < 0x7fffffffffffffff) {
          uVar5 = local_28.rlim_cur;
        }
        if (local_28.rlim_cur == 0xffffffffffffffff) {
          uVar5 = 0xffffffffffffffff;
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
            return uVar5;
          }
          if (uVar3 - 6 < 2) {
            lVar11 = 0;
            fastMemset(auStack_a7,0,0x7f);
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???] */
            local_a8 = 1;
            syscall(0);
            iVar4 = 0;
            do {
              bVar9 = auStack_a7[lVar11 + -1];
              if (bVar9 != 0) {
                iVar2 = POPCOUNT((uint)bVar9);
                iVar4 = iVar4 + iVar2;
                lVar10 = (ulong)(iVar2 - (iVar2 == 0 ^ 1)) + 1;
                do {
                  bVar9 = bVar9 - 1 & bVar9;
                  lVar10 = lVar10 + -1;
                } while (lVar10 != 0);
                auStack_a7[lVar11 + -1] = bVar9;
              }
              lVar11 = lVar11 + 1;
            } while (lVar11 != 0x80);
            return (long)iVar4;
          }
          if (uVar3 == 4) {
            return _DAT_01030960;
          }
          if (uVar3 != 5) {
            return uVar5;
          }
        }
        else {
          if (uVar3 < 0xb) {
            if (1 < uVar3 - 8) {
              if (uVar3 == 10) {
                return 0;
              }
              return uVar5;
            }
            _sysinfo(&sStack_218);
            uVar5 = 1;
            if (1 < (ulong)sStack_218.mem_unit) {
              uVar5 = (ulong)sStack_218.mem_unit;
            }
            uVar8 = sStack_218.bufferram + sStack_218.freeram;
            if (name == 0x55) {
              uVar8 = sStack_218.totalram;
            }
            uVar5 = (uVar8 * uVar5) / _DAT_01030960;
            if (uVar5 < 0x7fffffffffffffff) {
              return uVar5;
            }
            return 0x7fffffffffffffff;
          }
          if (uVar3 - 0xc < 2) {
            uVar7 = _getauxval(0x33);
            uVar8 = 0x1000;
            if (0x1000 < (long)uVar7) {
              uVar8 = uVar7;
            }
            if (name == 0xfa) {
              return uVar8 + 0x1800;
            }
            return uVar8;
          }
          if (uVar3 != 0xb) {
            return uVar5;
          }
        }
        uVar5 = 0x7fffffff;
      }
    }
  }
  else {
    piVar6 = __errno_location();
    *piVar6 = 0x16;
    uVar5 = 0xffffffffffffffff;
  }
  return uVar5;
}

