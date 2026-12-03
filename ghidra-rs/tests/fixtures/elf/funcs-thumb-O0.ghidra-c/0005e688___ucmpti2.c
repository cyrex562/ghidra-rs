
i32 __ucmpti2(u128 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar2 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar1 = SUB164((undefined1  [16])a >> 0x20,0);
  return ((uint)(in_stack_0000000c <= uVar3 &&
                (uint)(uVar2 < in_stack_00000008 ||
                      in_stack_00000008 - uVar2 <
                      (uint)(uVar1 < in_stack_00000004 ||
                            in_stack_00000004 - uVar1 < (uint)((uint)a <= in_stack_00000000))) <=
                in_stack_0000000c - uVar3) -
         (uint)(uVar3 <= in_stack_0000000c &&
               (uint)(in_stack_00000008 < uVar2 ||
                     uVar2 - in_stack_00000008 <
                     (uint)(in_stack_00000004 < uVar1 ||
                           uVar1 - in_stack_00000004 < (uint)(in_stack_00000000 <= (uint)a))) <=
               uVar3 - in_stack_0000000c)) + 1;
}

