
void __tanx(compiler_rt_f80__struct_2_Abi x)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi b;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  uint in_stack_00000000;
  uint local_80;
  uint local_7c;
  ushort local_78 [2];
  undefined1 local_74 [8];
  undefined4 uStack_6c;
  undefined2 local_68;
  uint local_60;
  uint uStack_5c;
  undefined2 local_58;
  uint local_40;
  uint local_3c;
  ushort local_38;
  uint local_30;
  uint local_2c;
  ushort local_28;
  
  uVar5 = x._12_4_;
  uVar4 = x._8_4_;
  puVar2 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar1 = (ushort)in_stack_00000000;
  local_78[0] = uVar1;
                    /* Unresolved local var: f80[2] y@[DW_OP_breg13(sp): +64]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = in_stack_00000000 & 0x7fff;
  local_80 = uVar4;
  local_7c = uVar5;
  local_40 = uVar4;
  local_3c = uVar5;
  local_38 = uVar1;
  if (uVar3 == 0x7fff) {
    local_28 = uVar1 ^ 0x8000;
    local_30 = uVar4;
    local_2c = uVar5;
    add_f80(in_q0,in_q1);
  }
  else {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    uVar6 = uVar4 ^ 0x2168c235 | uVar5 ^ 0xc90fdaa2;
    bVar7 = uVar6 == 0;
    if (bVar7) {
      uVar6 = 0x3ffe;
    }
                    /* Unresolved local var: u80 b_fraction@[???] */
    if ((bVar7 && uVar3 == uVar6) ||
       (0x3ffe < uVar3 ||
        uVar3 - 0x3ffe <
        (uint)(0xc90fdaa2 < uVar5 || uVar5 + 0x36f0255e < (uint)(0x2168c234 < uVar4)))) {
      rem_pio2l__func_45(in_q0,(f80 (*) [2])&local_80);
      tanx(in_q0,in_q1,(i32)&local_30);
      *puVar2 = local_30;
      puVar2[1] = local_2c;
      *(ushort *)(puVar2 + 2) = local_28;
      return;
    }
    if (uVar3 < 0x3fdf) {
      if (uVar3 == 0) {
        b.mantissa._4_4_ = local_74._0_4_;
        b.mantissa._0_2_ = uVar1;
        b.mantissa._2_2_ = local_78[1];
        b._8_4_ = 0;
        b._12_4_ = 0x80000000;
        a._8_8_ = x._8_8_;
        a.mantissa = ZEXT48(&local_30);
        __mulxf3(a,b);
      }
      else {
        local_2c = 0x80000000;
        local_30 = 0;
        local_28 = 0x4077;
        add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        uStack_6c = uStack_5c;
        local_74._4_4_ = local_60;
        local_68 = local_58;
      }
      *puVar2 = uVar4;
      puVar2[1] = uVar5;
      *(ushort *)(puVar2 + 2) = uVar1;
      return;
    }
    tanx(in_q0,in_q1,(i32)&local_60);
  }
  *puVar2 = local_60;
  puVar2[1] = uStack_5c;
  *(undefined2 *)(puVar2 + 2) = local_58;
  return;
}

