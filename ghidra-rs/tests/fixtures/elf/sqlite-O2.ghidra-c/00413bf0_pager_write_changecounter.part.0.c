
void pager_write_changecounter_part_0(long param_1)

{
  uint uVar1;
  
  uVar1 = *(uint *)(*(long *)(param_1 + 0x28) + 0x88);
  uVar1 = (uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18) + 1;
  uVar1 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 * 0x1000000;
  *(uint *)(*(long *)(param_1 + 8) + 0x18) = uVar1;
  *(uint *)(*(long *)(param_1 + 8) + 0x5c) = uVar1;
  *(undefined4 *)(*(long *)(param_1 + 8) + 0x60) = 0x48572e00;
  return;
}

