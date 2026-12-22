
/* WARNING: Removing unreachable block (ram,0x0047919c) */
/* WARNING: Removing unreachable block (ram,0x004791cc) */
/* WARNING: Removing unreachable block (ram,0x004791fc) */

ulonglong __floatdihf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar4 = (longlong)param_1 >> 0x3f;
  uVar3 = (param_1 ^ uVar4) - uVar4;
  uVar1 = uVar3;
  __clzdi2();
  uVar5 = (uint)(uVar1 ^ 0x3f);
  if (uVar5 < 0xb) {
    uVar3 = uVar3 << (10U - (char)(uVar1 ^ 0x3f) & 0xf) ^ 0x400;
  }
  else {
    uVar2 = 0x34 - uVar1 & 0x3f;
    if (0xf < (uVar5 & 0x7f)) {
      return uVar4 & 0xffff8000 | 0x7c00;
    }
    uVar3 = ((uVar3 >> (sbyte)uVar2 ^ 0x800) + 1 & 0xfffe) >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI332_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar2);
  }
  return uVar3 + (0x4e - uVar1) * 0x400 | uVar4 & 0xffff8000;
}

