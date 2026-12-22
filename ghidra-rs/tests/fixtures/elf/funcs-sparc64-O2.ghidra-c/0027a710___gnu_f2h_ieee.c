
/* WARNING: Removing unreachable block (ram,0x0027a710) */
/* WARNING: Removing unreachable block (ram,0x0027a854) */

ulonglong __gnu_f2h_ieee(uint param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  uint uVar4;
  ulonglong uVar5;
  
  uVar1 = (ulonglong)param_1 & 0xffffffff7fffffff;
  uVar4 = (uint)uVar1;
  if (uVar4 + 0xc7800000 < uVar4 + 0xb8800000) {
    uVar1 = uVar1 >> 0xd;
    if ((param_1 & 0x1fff) < 0x1001) {
      uVar2 = uVar1 + 0x4000;
      if ((param_1 & 0x1fff) == 0x1000) {
        uVar2 = uVar2 + (uVar1 & 1);
      }
      goto LAB_0027a844;
    }
    uVar2 = 0x4001;
  }
  else {
    if (0x7f800000 < uVar4) {
      uVar2 = uVar1 >> 0xd & 0x1ff | 0x7e00;
      goto LAB_0027a844;
    }
    if (0x477fffff < uVar4) {
      uVar2 = 0x7c00;
      goto LAB_0027a844;
    }
    lVar3 = 0x71 - (uVar1 >> 0x17);
    uVar2 = 0;
    if (0x17 < (uint)lVar3) goto LAB_0027a844;
    uVar2 = (ulonglong)param_1 & 0xffffffff007fffff | 0x800000;
    uVar5 = uVar2 >> ((byte)lVar3 & 0x1f);
    uVar4 = (uint)uVar5 & 0x1fff |
            (uint)((int)(uVar2 << ((char)(uVar1 >> 0x17) + 0xfU & 0x1f)) != 0);
    uVar2 = (uVar5 & 0xffffffff) >> 0xd;
    if (0x1000 < uVar4) {
      uVar2 = uVar2 + 1;
      goto LAB_0027a844;
    }
    if (uVar4 != 0x1000) goto LAB_0027a844;
    uVar1 = uVar2 & 1;
  }
  uVar2 = uVar1 + uVar2;
LAB_0027a844:
  return uVar2 | (ulonglong)(param_1 >> 0x10) & 0x8000;
}

