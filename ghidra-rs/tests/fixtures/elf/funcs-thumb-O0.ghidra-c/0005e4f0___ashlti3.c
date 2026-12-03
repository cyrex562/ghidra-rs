
void __ashlti3(i128 a,i32 b)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  uint in_stack_00000004;
  uint in_stack_00000008;
  
  uVar5 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar4 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar1 = (uint *)a;
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,false) output@[???] */
  if ((int)in_stack_00000008 < 0x40) {
    if (in_stack_00000008 != 0) {
      uVar6 = -in_stack_00000008 & 0x3f;
      uVar2 = (uint)b >> (0x20 - in_stack_00000008 & 0xff) |
              in_stack_00000004 << (in_stack_00000008 & 0xff);
      uVar7 = uVar4 >> uVar6 | uVar5 << (0x20 - uVar6 & 0xff);
      uVar8 = uVar5 >> uVar6;
      if (-1 < (int)(uVar6 - 0x20)) {
        uVar7 = uVar5 >> (uVar6 - 0x20 & 0xff);
        uVar8 = 0;
      }
      uVar6 = in_stack_00000008 - 0x20;
      bVar9 = -1 < (int)uVar6;
      if (bVar9) {
        uVar2 = b << (uVar6 & 0xff);
      }
      uVar3 = b << (in_stack_00000008 & 0xff);
      if (bVar9) {
        uVar3 = 0;
      }
      uVar5 = uVar4 >> (0x20 - in_stack_00000008 & 0xff) | uVar5 << (in_stack_00000008 & 0xff);
      if (bVar9) {
        uVar5 = uVar4 << (uVar6 & 0xff);
      }
      uVar4 = uVar4 << (in_stack_00000008 & 0xff);
      if (bVar9) {
        uVar4 = 0;
      }
      *puVar1 = uVar4;
      puVar1[1] = uVar5;
      puVar1[2] = uVar7 | uVar3;
      puVar1[3] = uVar8 | uVar2;
      return;
    }
  }
  else {
    uVar8 = in_stack_00000008 & 0x3f;
    in_stack_00000004 = uVar4 >> (0x20 - uVar8 & 0xff) | uVar5 << uVar8;
    uVar2 = uVar8 - 0x20;
    uVar5 = 0;
    if (-1 < (int)uVar2) {
      in_stack_00000004 = uVar4 << (uVar2 & 0xff);
    }
    b = uVar4 << uVar8;
    if (-1 < (int)uVar2) {
      b = 0;
    }
    uVar4 = 0;
  }
  *puVar1 = uVar4;
  puVar1[1] = uVar5;
  puVar1[2] = b;
  puVar1[3] = in_stack_00000004;
  return;
}

