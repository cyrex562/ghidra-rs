
void truncq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  undefined1 b [16];
  uint uVar1;
  uint uVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  undefined1 a [16];
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint auStackY_278 [128];
  uint local_64 [4];
  uint local_54;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined1 local_38 [16];
  
  uVar7 = x.hi._4_4_;
  uVar8 = (uint)x.hi;
  puVar3 = (uint *)x.lo;
                    /* Unresolved local var: u128 m@[???]
                       Unresolved local var: i32 e@[???] */
  uVar2 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  if (uVar2 < 0x406f) {
    uVar1 = uVar2 - 0x3fef;
    if (uVar2 < 0x3fff) {
      uVar1 = 1;
    }
    uVar2 = uVar1 >> 3 & 0xc;
    uVar5 = uVar1 & 0x1f ^ 0x1f;
    uVar6 = *(uint *)((int)local_64 + (uVar2 - 8));
    uVar4 = *(uint *)((int)auStackY_278 + uVar2 + 0x208);
    uVar9 = uVar6 >> (uVar1 & 0x1f);
    uVar10 = uVar4 >> (uVar1 & 0x1f) | (uVar6 << 1) << uVar5;
    uVar6 = *(uint *)((int)auStackY_278 + uVar2 + 0x204);
    uVar4 = uVar6 >> (uVar1 & 0x1f) | (uVar4 << 1) << uVar5;
    uVar2 = *(uint *)((int)auStackY_278 + uVar2 + 0x200) >> (uVar1 & 0x1f) | (uVar6 << 1) << uVar5;
    a._12_4_ = uVar2 & uVar8 | uVar10 & in_stack_00000010;
    if (a._12_4_ != 0 || ((uVar4 & uVar7) != 0 || (uVar9 & in_stack_00000014) != 0)) {
      a._4_4_ = local_64 + 3;
      local_40 = 0;
      local_3c = 0x40770000;
      local_44 = 0;
      local_48 = 0;
      b._8_4_ = 0xffffffff;
      b._0_8_ = 0xffffffffffffffff;
      b._12_4_ = 0xffffffff;
      a._0_4_ = local_38;
      a._8_4_ = &local_48;
      local_64[3] = uVar8;
      local_54 = uVar7;
      add_f128((f128)a,(f128)b);
      uVar7 = uVar7 & ~uVar4;
      in_stack_00000014 = in_stack_00000014 & ~uVar9;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      in_stack_00000010 = in_stack_00000010 & ~uVar10;
      uVar8 = uVar8 & ~uVar2;
    }
  }
  puVar3[2] = in_stack_00000010;
  *puVar3 = uVar8;
  puVar3[3] = in_stack_00000014;
  puVar3[1] = uVar7;
  return;
}

