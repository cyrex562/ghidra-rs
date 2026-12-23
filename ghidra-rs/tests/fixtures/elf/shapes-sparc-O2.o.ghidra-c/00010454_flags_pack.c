
/* WARNING: Removing unreachable block (ram,0x00010454) */
/* WARNING: Removing unreachable block (ram,0x0001047c) */

undefined8 flags_pack(uint param_1,uint param_2,uint param_3)

{
  uint uVar1;
  
  uVar1 = (param_3 & 0xfff) << 4;
  return CONCAT44(uVar1,(param_2 & 7) << 1 | param_1 & 1 | uVar1);
}

