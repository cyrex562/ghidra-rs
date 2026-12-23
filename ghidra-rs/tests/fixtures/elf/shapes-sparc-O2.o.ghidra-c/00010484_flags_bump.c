
/* WARNING: Removing unreachable block (ram,0x00010484) */
/* WARNING: Removing unreachable block (ram,0x000104c4) */

ulonglong flags_bump(uint *param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = *param_1;
  uVar3 = uVar1 + 0x10000 & 0xfff0000;
  uVar2 = uVar1 & 0xf000ffff;
  if (0xfa00000 < uVar3) {
    uVar2 = uVar1 & 0x7000ffff;
  }
  uVar3 = uVar3 | uVar2;
  uVar2 = uVar3 >> 0x10;
  *param_1 = uVar3;
  return CONCAT44(uVar2,uVar2) & 0xfff00000fff;
}

