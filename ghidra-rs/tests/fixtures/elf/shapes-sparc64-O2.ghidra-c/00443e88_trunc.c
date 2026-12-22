
/* WARNING: Removing unreachable block (ram,0x00443e88) */
/* WARNING: Removing unreachable block (ram,0x00443efc) */

double trunc(double __x)

{
  ulonglong uVar1;
  uint uVar2;
  byte bVar3;
  
  uVar1 = (ulonglong)__x >> 0x34 & 0x7ff;
  uVar2 = (uint)uVar1;
  if (uVar2 < 0x433) {
    bVar3 = (char)uVar1 + 0xd;
    if (uVar2 < 0x3ff) {
      bVar3 = 1;
    }
    uVar1 = 0xffffffffffffffff >> (bVar3 & 0x3f);
    if ((uVar1 & (ulonglong)__x) != 0) {
      __x = (double)((ulonglong)__x & ~uVar1);
    }
  }
  return __x;
}

