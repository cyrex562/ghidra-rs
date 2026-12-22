
/* WARNING: Removing unreachable block (ram,0x00101468) */
/* WARNING: Removing unreachable block (ram,0x001014ac) */

ulonglong flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar1 = *param_1;
  uVar3 = (ulonglong)uVar1 + 0x10000 & 0xfff0000;
  uVar4 = (uint)uVar3;
  uVar2 = uVar1 & 0xf000ffff;
  if (0xfa00000 < uVar4) {
    uVar2 = uVar1 & 0x7000ffff;
  }
  *param_1 = uVar4 | uVar2;
  return uVar3 >> 0x10;
}

