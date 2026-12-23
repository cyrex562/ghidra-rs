
/* WARNING: Removing unreachable block (ram,0x00010090) */
/* WARNING: Removing unreachable block (ram,0x000100c0) */

undefined8 union_swap(uint param_1)

{
  uint uVar1;
  
  uVar1 = param_1 >> 8 & 0xff00 | param_1 >> 0x18;
  return CONCAT44(uVar1,param_1 << 0x18 | (param_1 & 0xff00) << 8 | uVar1);
}

