
long sysconf(int name)

{
  short sVar1;
  int iVar2;
  uint uVar3;
  ulong uVar4;
  int *piVar5;
  int iVar6;
  byte bVar7;
  long lVar8;
  long in_r12;
  long lVar9;
  undefined1 auStack_218 [32];
  long lStack_1f8;
  long lStack_1f0;
  long lStack_1e0;
  uint uStack_1b0;
  byte bStack_a8;
  u8 auStack_a7 [127];
  ulong auStack_28 [2];
  
  if (((uint)name < 0xfb) &&
     (sVar1 = *(short *)(in_r12 + -0x16ac0 + (ulong)(uint)name * 2), sVar1 != 0)) {
    uVar4 = (ulong)sVar1;
    if (sVar1 < -1) {
      if ((name == 4) || (name == 1)) {
        FUN_01017afc((int)sVar1 & 0x3fff,auStack_28);
        uVar4 = 0x7fffffffffffffff;
        if (auStack_28[0] < 0x7fffffffffffffff) {
          uVar4 = auStack_28[0];
        }
        if (auStack_28[0] == 0xffffffffffffffff) {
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
            lVar9 = 0;
            fastMemset(auStack_a7,0,0x7f);
            bStack_a8 = 1;
            syscall(0);
            iVar6 = 0;
            do {
              bVar7 = auStack_a7[lVar9 + -1];
              if (bVar7 != 0) {
                iVar2 = POPCOUNT((uint)bVar7);
                iVar6 = iVar6 + iVar2;
                lVar8 = (ulong)(iVar2 - (iVar2 == 0 ^ 1)) + 1;
                do {
                  bVar7 = bVar7 - 1 & bVar7;
                  lVar8 = lVar8 + -1;
                } while (lVar8 != 0);
                auStack_a7[lVar9 + -1] = bVar7;
              }
              lVar9 = lVar9 + 1;
            } while (lVar9 != 0x80);
            return (long)iVar6;
          }
          if (uVar3 == 4) {
            return *(long *)(in_r12 + 0x2141c);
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
            if (1 < (ulong)uStack_1b0) {
              uVar4 = (ulong)uStack_1b0;
            }
            lVar9 = lStack_1e0 + lStack_1f0;
            if (name == 0x55) {
              lVar9 = lStack_1f8;
            }
            uVar4 = (lVar9 * uVar4) / *(ulong *)(in_r12 + 0x2141c);
            if (uVar4 < 0x7fffffffffffffff) {
              return uVar4;
            }
            return 0x7fffffffffffffff;
          }
          if (uVar3 - 0xc < 2) {
            lVar8 = FUN_01017c60(0x33);
            lVar9 = 0x1000;
            if (0x1000 < lVar8) {
              lVar9 = lVar8;
            }
            if (name == 0xfa) {
              return lVar9 + 0x1800;
            }
            return lVar9;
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

