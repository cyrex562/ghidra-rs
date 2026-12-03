
void __ashrti3(i128 a,i32 b)

{
  uint uVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  uint in_stack_00000004;
  uint in_stack_00000008;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar5 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar2 = (uint *)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i128,true) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,true) output@[???] */
  uVar1 = (int)in_stack_00000004 >> 0x1f;
  if ((int)in_stack_00000008 < 0x40) {
    if (in_stack_00000008 != 0) {
      uVar6 = -in_stack_00000008 & 0x3f;
      uVar8 = uVar6 - 0x20;
      uVar7 = (uint)b >> (0x20 - uVar6 & 0xff) | in_stack_00000004 << uVar6;
      uVar6 = b << uVar6;
      if (-1 < (int)uVar8) {
        uVar7 = b << (uVar8 & 0xff);
      }
      if (-1 < (int)uVar8) {
        uVar6 = 0;
      }
      uVar8 = in_stack_00000008 - 0x20;
      bVar10 = -1 < (int)uVar8;
      uVar5 = uVar5 >> (in_stack_00000008 & 0xff) | uVar3 << (0x20 - in_stack_00000008 & 0xff);
      if (bVar10) {
        uVar5 = uVar3 >> (uVar8 & 0xff);
      }
      uVar3 = uVar3 >> (in_stack_00000008 & 0xff);
      if (bVar10) {
        uVar3 = 0;
      }
      uVar9 = (uint)b >> (in_stack_00000008 & 0xff) |
              in_stack_00000004 << (0x20 - in_stack_00000008 & 0xff);
      uVar4 = (int)in_stack_00000004 >> (in_stack_00000008 & 0xff);
      if (bVar10) {
        uVar9 = (int)in_stack_00000004 >> (uVar8 & 0xff);
        uVar4 = uVar1;
      }
      *puVar2 = uVar6 | uVar5;
      puVar2[1] = uVar7 | uVar3;
      puVar2[2] = uVar9;
      puVar2[3] = uVar4;
      return;
    }
  }
  else {
    uVar6 = in_stack_00000008 & 0x3f;
    uVar5 = (uint)b >> uVar6 | in_stack_00000004 << (0x20 - uVar6 & 0xff);
    uVar3 = (int)in_stack_00000004 >> uVar6;
    if (-1 < (int)(uVar6 - 0x20)) {
      uVar5 = (int)in_stack_00000004 >> (uVar6 - 0x20 & 0xff);
      uVar3 = uVar1;
    }
    in_stack_00000004 = uVar1;
    b = uVar1;
  }
  *puVar2 = uVar5;
  puVar2[1] = uVar3;
  puVar2[2] = b;
  puVar2[3] = in_stack_00000004;
  return;
}

