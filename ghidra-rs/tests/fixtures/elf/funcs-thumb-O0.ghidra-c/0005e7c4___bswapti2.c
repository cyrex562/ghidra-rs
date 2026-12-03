
void __bswapti2(u128 a)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint in_stack_00000000;
  uint in_stack_00000004;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar2 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar1 = (uint *)a;
  *puVar1 = in_stack_00000004 << 0x18 | (in_stack_00000004 >> 8 & 0xff) << 0x10 |
            (in_stack_00000004 >> 0x10 & 0xff) << 8 | in_stack_00000004 >> 0x18;
  puVar1[1] = in_stack_00000000 << 0x18 | (in_stack_00000000 >> 8 & 0xff) << 0x10 |
              (in_stack_00000000 >> 0x10 & 0xff) << 8 | in_stack_00000000 >> 0x18;
  puVar1[2] = uVar3 << 0x18 | (uVar3 >> 8 & 0xff) << 0x10 | (uVar3 >> 0x10 & 0xff) << 8 |
              uVar3 >> 0x18;
  puVar1[3] = uVar2 << 0x18 | (uVar2 >> 8 & 0xff) << 0x10 | (uVar2 >> 0x10 & 0xff) << 8 |
              uVar2 >> 0x18;
  return;
}

