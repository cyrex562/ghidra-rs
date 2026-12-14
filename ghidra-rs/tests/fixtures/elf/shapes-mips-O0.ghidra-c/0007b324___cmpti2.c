
i32 __cmpti2(i128 a)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint in_stack_00000018;
  uint in_stack_0000001c;
  
  uVar8 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar7 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar6 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar5 = uVar8 ^ in_stack_0000001c;
  bVar3 = (int)uVar8 < (int)in_stack_0000001c;
  if (uVar5 == 0) {
    bVar3 = uVar7 < in_stack_00000018;
  }
  bVar1 = uVar6 < in_stack_00000014;
  if ((uVar6 ^ in_stack_00000014) == 0) {
    bVar1 = (uint)a < in_stack_00000010;
  }
  bVar4 = (int)in_stack_0000001c < (int)uVar8;
  if (uVar5 == 0) {
    bVar4 = in_stack_00000018 < uVar7;
  }
  bVar2 = in_stack_00000014 < uVar6;
  if ((uVar6 ^ in_stack_00000014) == 0) {
    bVar2 = in_stack_00000010 < (uint)a;
  }
  if ((uVar7 ^ in_stack_00000018) == 0 && uVar5 == 0) {
    bVar3 = bVar1;
  }
  if ((uVar7 ^ in_stack_00000018) == 0 && uVar5 == 0) {
    bVar4 = bVar2;
  }
  return ((uint)bVar4 - (uint)bVar3) + 1;
}

