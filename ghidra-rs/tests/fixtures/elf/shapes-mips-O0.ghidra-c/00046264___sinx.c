
void __sinx(compiler_rt_f80__struct_2_Abi x)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f80__struct_2_Abi b;
  ushort uVar3;
  uint uVar4;
  uint *puVar5;
  undefined2 uVar6;
  f80 (*y) [2];
  uint *puVar7;
  compiler_rt_f80__struct_2_Abi a;
  ushort in_stack_00000010;
  undefined4 in_stack_ffffff58;
  undefined4 in_stack_ffffff5c;
  undefined2 in_stack_ffffff60;
  i32 in_stack_ffffff64;
  uint local_88;
  f80 (*local_84) [2];
  undefined4 local_80;
  undefined4 local_7c;
  uint local_78;
  f80 (*local_74) [2];
  ushort local_70;
  uint local_68;
  f80 (*local_64) [2];
  uint local_60;
  uint local_5c;
  undefined1 auStack_58 [16];
  uint local_48;
  f80 (*local_44) [2];
  uint local_38;
  f80 (*local_34) [2];
  ushort local_30;
  
  y = x._12_4_;
  uVar4 = x._8_4_;
  puVar5 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: f80[2] y@[DW_OP_breg29(sp): +80]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = in_stack_00000010 & 0x7fff;
  local_80 = CONCAT22(local_80._2_2_,in_stack_00000010);
  local_88 = uVar4;
  local_84 = y;
  local_48 = uVar4;
  local_44 = y;
  if (uVar3 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_30 = in_stack_00000010 ^ 0x8000;
    local_38 = uVar4;
    local_34 = y;
    add_f80((f80)CONCAT28((short)&local_38,CONCAT44(&local_48,&local_68)),
            (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)));
  }
  else {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if ((uVar4 != 0x2168c235 || ((uint)y ^ 0xc90fdaa2) != 0) || (uVar3 != 0x3ffe)) {
                    /* Unresolved local var: u80 b_fraction@[???] */
      bVar2 = y < (f80 (*) [2])0xc90fdaa2;
      if (((uint)y ^ 0xc90fdaa2) == 0) {
        bVar2 = uVar4 < 0x2168c235;
      }
      bVar1 = uVar3 < 0x3ffe;
      if (uVar3 == 0x3ffe) {
        bVar1 = bVar2;
      }
      if (bVar1) {
        if (uVar3 < 0x3fdf) {
          if ((in_stack_00000010 & 0x7fff) == 0) {
            puVar7 = &local_38;
            b.mantissa._4_4_ = local_7c;
            b.mantissa._0_4_ = local_80;
            b._8_4_ = 0;
            b._12_4_ = 0x80000000;
            a.mantissa._4_4_ = local_80;
            a.mantissa._0_4_ = puVar7;
            a._8_8_ = x._8_8_;
            __mulxf3(a,b);
          }
          else {
            local_34 = (f80 (*) [2])0x80000000;
            local_30 = 0x4077;
            local_38 = 0;
            add_f80((f80)CONCAT28((short)&local_38,CONCAT44(&local_48,&local_68)),
                    (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
            puVar7 = &local_78;
            local_78 = local_68;
            local_74 = local_64;
            local_70 = (ushort)local_60;
          }
          local_60 = puVar7[2];
          local_5c = puVar7[3];
          local_64 = (f80 (*) [2])puVar7[1];
          local_64 = y;
          local_68 = uVar4;
          local_60._0_2_ = in_stack_00000010;
        }
        else {
          sinx((f80)CONCAT28(0xe90,CONCAT44(&local_88,&local_68)),
               (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)),
               in_stack_ffffff64);
        }
        goto LAB_000464a4;
      }
    }
    uVar4 = rem_pio2l__func_36((f80)CONCAT28(x.exponent,CONCAT44(&local_68,&local_88)),y);
    uVar6 = SUB42(auStack_58,0);
    switch(uVar4 & 3) {
    case 0:
      sinx((f80)CONCAT28(uVar6,CONCAT44(&local_68,&local_38)),
           (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)),
           in_stack_ffffff64);
      local_60._0_2_ = local_30;
      break;
    case 1:
      cosx((f80)CONCAT28(uVar6,CONCAT44(&local_68,&local_38)),
           (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)));
      local_60._0_2_ = local_30;
      break;
    case 2:
      sinx((f80)CONCAT28(uVar6,CONCAT44(&local_68,&local_38)),
           (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)),
           in_stack_ffffff64);
      local_60._0_2_ = local_30 ^ 0x8000;
      break;
    case 3:
      cosx((f80)CONCAT28(uVar6,CONCAT44(&local_68,&local_38)),
           (f80)CONCAT28(in_stack_ffffff60,CONCAT44(in_stack_ffffff5c,in_stack_ffffff58)));
      local_60._0_2_ = local_30 ^ 0x8000;
    }
    local_64 = local_34;
    local_68 = local_38;
  }
LAB_000464a4:
  puVar5[1] = (uint)local_64;
  *puVar5 = local_68;
  *(ushort *)(puVar5 + 2) = (ushort)local_60;
  return;
}

