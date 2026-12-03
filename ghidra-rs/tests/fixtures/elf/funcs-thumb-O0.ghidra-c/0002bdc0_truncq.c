
void truncq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  f128 in_q0;
  f128 in_q1;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint local_80;
  uint local_78 [9];
  uint local_54;
  undefined8 local_48;
  undefined8 uStack_40;
  
  local_80 = x.hi._4_4_;
  uVar3 = (uint)x.hi;
  puVar1 = (uint *)x.lo;
                    /* Unresolved local var: u128 m@[???]
                       Unresolved local var: i32 e@[???] */
  uVar2 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if (uVar2 < 0x406f) {
    local_78[7] = 0;
    local_78[6] = 0;
    local_78[5] = 0;
    local_78[4] = 0;
    local_78[3] = 0xffffffff;
    local_78[2] = 0xffffffff;
    local_78[1] = 0xffffffff;
    local_78[0] = 0xffffffff;
    uVar5 = uVar2 - 0x3fef;
    if (uVar2 < 0x3fff) {
      uVar5 = 1;
    }
    uVar2 = uVar5 & 0x1f;
    uVar7 = (uVar5 & 0x7f) >> 5;
    uVar5 = uVar2 ^ 0x1f;
    uVar8 = local_78[uVar7 + 3];
    uVar6 = local_78[uVar7 + 1] >> uVar2 | (local_78[uVar7 + 2] << 1) << uVar5;
    uVar4 = local_78[uVar7 + 2] >> uVar2 | (uVar8 << 1) << uVar5;
    uVar5 = local_78[uVar7] >> uVar2 | (local_78[uVar7 + 1] << 1) << uVar5;
    if (!(((uVar5 & uVar3) == 0 && (uVar4 & in_stack_00000000) == 0) &&
         ((uVar6 & local_80) == 0 && (in_stack_00000004 & uVar8 >> uVar2) == 0))) {
      local_48 = DAT_0002bf50;
      uStack_40 = DAT_0002bf58;
      local_78[8] = uVar3;
      local_54 = local_80;
      add_f128(in_q0,in_q1);
      uVar3 = uVar3 & ~uVar5;
      local_80 = local_80 & ~uVar6;
      in_stack_00000000 = in_stack_00000000 & ~uVar4;
      in_stack_00000004 = in_stack_00000004 & ~(uVar8 >> uVar2);
    }
  }
  *puVar1 = uVar3;
  puVar1[1] = local_80;
  puVar1[2] = in_stack_00000000;
  puVar1[3] = in_stack_00000004;
  return;
}

