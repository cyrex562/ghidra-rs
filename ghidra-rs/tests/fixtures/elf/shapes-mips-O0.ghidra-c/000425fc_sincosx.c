
void sincosx(compiler_rt_f80__struct_2_Abi x,compiler_rt_f80__struct_2_Abi *r_sin,
            compiler_rt_f80__struct_2_Abi *r_cos)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f80__struct_2_Abi b;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  f80 (*y) [2];
  compiler_rt_f80__struct_2_Abi a;
  undefined4 in_stack_ffffff68;
  undefined4 in_stack_ffffff6c;
  undefined2 in_stack_ffffff70;
  i32 in_stack_ffffff74;
  uint local_78;
  uint local_74;
  undefined4 local_70;
  undefined4 local_6c;
  uint local_68;
  uint local_64;
  ushort local_60;
  undefined1 auStack_58 [16];
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
                    /* Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 c@[???] */
  a.mantissa._4_4_ = x.mantissa._4_4_;
  uVar4 = (uint)x.mantissa;
                    /* Unresolved local var: f80[2] y@[DW_OP_breg29(sp): +64]
                       Unresolved local var: f80 s@[DW_OP_breg29(sp): +96]
                       Unresolved local var: f80 c@[DW_OP_breg29(sp): +112]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = x._8_4_ & 0x7fff;
  uVar5 = x.exponent;
  local_70 = CONCAT22(local_70._2_2_,uVar5);
  local_78 = uVar4;
  local_74 = a.mantissa._4_4_;
  if (uVar3 == 0x7fff) {
                    /* Unresolved local var: f80 result@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_30 = uVar5 ^ 0x8000;
    local_48 = uVar4;
    local_44 = a.mantissa._4_4_;
    local_40 = uVar5;
    local_38 = uVar4;
    local_34 = a.mantissa._4_4_;
    add_f80((f80)CONCAT28((short)&local_38,CONCAT44(&local_48,&local_68)),
            (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)));
    local_34 = local_64;
    uVar4 = local_68;
    uVar5 = local_60;
  }
  else {
    y = (f80 (*) [2])0xc90fdaa2;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if ((uVar4 != 0x2168c235 || (a.mantissa._4_4_ ^ 0xc90fdaa2) != 0) || (uVar3 != 0x3ffe)) {
                    /* Unresolved local var: u80 b_fraction@[???] */
      bVar2 = a.mantissa._4_4_ < 0xc90fdaa2;
      if ((a.mantissa._4_4_ ^ 0xc90fdaa2) == 0) {
        bVar2 = uVar4 < 0x2168c235;
      }
      y = (f80 (*) [2])(uVar3 ^ 0x3ffe);
      bVar1 = uVar3 < 0x3ffe;
      if (y == (f80 (*) [2])0x0) {
        bVar1 = bVar2;
      }
      if (bVar1) {
        if (uVar3 < 0x3fbf) {
          if (uVar3 == 0) {
            in_stack_ffffff70 = 0;
            b.mantissa._4_4_ = local_6c;
            b.mantissa._0_4_ = local_70;
            b._8_4_ = 0;
            b._12_4_ = 0x80000000;
            a.mantissa._0_4_ = &local_68;
            a._8_8_ = x.mantissa;
            in_stack_ffffff68 = local_70;
            __mulxf3(a,b);
            in_stack_ffffff6c = local_6c;
          }
          local_44 = 0x80000000;
          local_40 = 0x3fff;
          local_48 = 0;
          local_38 = uVar4;
          local_34 = a.mantissa._4_4_;
          local_30 = uVar5;
          add_f80((f80)CONCAT28((short)&local_38,CONCAT44(&local_48,&local_68)),
                  (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)));
          local_34 = a.mantissa._4_4_;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        }
        else {
          sinx((f80)CONCAT28(0xe90,CONCAT44(&local_78,&local_38)),
               (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)),
               in_stack_ffffff74);
          cosx((f80)CONCAT28(0xe90,CONCAT44(&local_78,&local_68)),
               (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)));
          uVar4 = local_38;
          uVar5 = local_30;
        }
        goto LAB_000426b4;
      }
    }
    uVar3 = rem_pio2l__func_36((f80)CONCAT28(uVar5,CONCAT44(&local_68,&local_78)),y);
    sinx((f80)CONCAT28((short)auStack_58,CONCAT44(&local_68,&local_48)),
         (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)),
         in_stack_ffffff74);
    cosx((f80)CONCAT28((short)auStack_58,CONCAT44(&local_68,&local_38)),
         (f80)CONCAT28(in_stack_ffffff70,CONCAT44(in_stack_ffffff6c,in_stack_ffffff68)));
    local_64 = local_44;
    local_68 = local_48;
    uVar4 = local_48;
    switch(uVar3 & 3) {
    case 0:
      local_64 = local_34;
      local_68 = local_38;
      local_34 = local_44;
      uVar5 = local_40;
      local_60 = local_30;
      break;
    case 1:
      local_60 = local_40 ^ 0x8000;
      uVar4 = local_38;
      uVar5 = local_30;
      break;
    case 2:
      local_60 = local_30 ^ 0x8000;
      uVar5 = local_40 ^ 0x8000;
      local_64 = local_34;
      local_68 = local_38;
      local_34 = local_44;
      break;
    case 3:
      uVar5 = local_30 ^ 0x8000;
      uVar4 = local_38;
      local_60 = local_40;
    }
  }
LAB_000426b4:
  r_sin->exponent = uVar5;
  *(uint *)&r_sin->mantissa = uVar4;
  *(uint *)((int)&r_sin->mantissa + 4) = local_34;
  *(uint *)&r_cos->mantissa = local_68;
  *(uint *)((int)&r_cos->mantissa + 4) = local_64;
  r_cos->exponent = local_60;
  return;
}

