
/* WARNING: Removing unreachable block (ram,0x00480eac) */
/* WARNING: Removing unreachable block (ram,0x00480f34) */

ulonglong __bitreversesi2(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = (param_1 & 0xffffffff) >> 8 & 0xff00 | (param_1 & 0xffffffff) >> 0x18;
  uVar2 = (param_1 & 0xff00) << 8;
  uVar1 = (param_1 << 0x18 & 0xffffffff | uVar2 | uVar1) >> 4 & 0xf0f0f0f |
          ((param_1 << 0x18 | uVar2 | uVar1) & 0xf0f0f0f) << 4;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  return uVar1 >> 1 & 0x55555555 | (uVar1 & 0x55555555) << 1;
}

