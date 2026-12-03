
void __lshrti3(i128 a,i32 b)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  uint in_stack_00000004;
  uint in_stack_00000008;
  
  uVar4 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar2 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar1 = (uint *)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,false) output@[???] */
  if ((int)in_stack_00000008 < 0x40) {
    if (in_stack_00000008 != 0) {
      uVar3 = -in_stack_00000008 & 0x3f;
      uVar6 = uVar3 - 0x20;
      uVar5 = (uint)b >> (0x20 - uVar3 & 0xff) | in_stack_00000004 << uVar3;
      uVar3 = b << uVar3;
      if (-1 < (int)uVar6) {
        uVar5 = b << (uVar6 & 0xff);
      }
      if (-1 < (int)uVar6) {
        uVar3 = 0;
      }
      uVar6 = in_stack_00000008 - 0x20;
      bVar8 = -1 < (int)uVar6;
      uVar2 = uVar2 >> (in_stack_00000008 & 0xff) | uVar4 << (0x20 - in_stack_00000008 & 0xff);
      if (bVar8) {
        uVar2 = uVar4 >> (uVar6 & 0xff);
      }
      uVar4 = uVar4 >> (in_stack_00000008 & 0xff);
      if (bVar8) {
        uVar4 = 0;
      }
      uVar7 = (uint)b >> (in_stack_00000008 & 0xff) |
              in_stack_00000004 << (0x20 - in_stack_00000008 & 0xff);
      if (bVar8) {
        uVar7 = in_stack_00000004 >> (uVar6 & 0xff);
      }
      uVar6 = in_stack_00000004 >> (in_stack_00000008 & 0xff);
      if (bVar8) {
        uVar6 = 0;
      }
      *puVar1 = uVar3 | uVar2;
      puVar1[1] = uVar5 | uVar4;
      puVar1[2] = uVar7;
      puVar1[3] = uVar6;
      return;
    }
  }
  else {
    uVar3 = in_stack_00000008 & 0x3f;
    uVar4 = in_stack_00000004 >> uVar3;
    uVar2 = (uint)b >> uVar3 | in_stack_00000004 << (0x20 - uVar3 & 0xff);
    if (-1 < (int)(uVar3 - 0x20)) {
      uVar4 = 0;
      uVar2 = in_stack_00000004 >> (uVar3 - 0x20 & 0xff);
    }
    b = 0;
    in_stack_00000004 = 0;
  }
  *puVar1 = uVar2;
  puVar1[1] = uVar4;
  puVar1[2] = b;
  puVar1[3] = in_stack_00000004;
  return;
}

