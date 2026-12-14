
void __cosx(compiler_rt_f80__struct_2_Abi x)

{
  bool bVar1;
  bool bVar2;
  ushort uVar3;
  uint *puVar4;
  uint uVar5;
  undefined2 uVar6;
  uint uVar7;
  f80 (*y) [2];
  ushort in_stack_00000010;
  uint local_68;
  uint local_64;
  undefined1 local_60 [8];
  uint in_stack_ffffffa8;
  uint in_stack_ffffffac;
  ushort in_stack_ffffffb0;
  i32 in_stack_ffffffb4;
  undefined1 auStack_48 [16];
  uint local_38;
  uint local_34;
  undefined2 local_30;
  uint local_28;
  uint local_24;
  ushort local_20;
  
  local_64 = x._12_4_;
  local_68 = x._8_4_;
  puVar4 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: f80[2] y@[DW_OP_breg29(sp): +16]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar5 = in_stack_00000010 & 0x7fff;
  if (uVar5 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_28 = in_stack_ffffffa8;
    local_24 = in_stack_ffffffac;
    local_20 = in_stack_ffffffb0;
    local_38 = local_68;
    local_34 = local_64;
    uVar5 = local_28;
    local_28 = local_68;
    uVar7 = local_24;
    local_24 = local_64;
    uVar3 = local_20;
    local_20 = in_stack_00000010 ^ 0x8000;
    add_f80((f80)CONCAT28((short)&local_28,CONCAT44(&local_38,local_60 + 8)),
            (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)));
  }
  else {
    y = (f80 (*) [2])0xc90fdaa2;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    uVar7 = local_64 ^ 0xc90fdaa2;
    if ((local_68 != 0x2168c235 || uVar7 != 0) || (uVar5 != 0x3ffe)) {
                    /* Unresolved local var: u80 b_fraction@[???] */
      bVar1 = local_64 < 0xc90fdaa2;
      if (uVar7 == 0) {
        bVar1 = local_68 < 0x2168c235;
      }
      y = (f80 (*) [2])(uVar5 ^ 0x3ffe);
      bVar2 = uVar5 < 0x3ffe;
      if (y == (f80 (*) [2])0x0) {
        bVar2 = bVar1;
      }
      uVar7 = 0;
      if (bVar2) {
        if (uVar5 < 0x3fbf) {
          local_34 = 0x80000000;
          local_30 = 0x3fff;
          local_38 = 0;
          local_28 = in_stack_ffffffa8;
          local_24 = in_stack_ffffffac;
          local_20 = in_stack_ffffffb0;
          uVar5 = local_28;
          local_28 = local_68;
          uVar7 = local_24;
          local_24 = local_64;
          add_f80((f80)CONCAT28((short)&local_28,CONCAT44(&local_38,local_60 + 8)),
                  (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        }
        else {
          local_28 = in_stack_ffffffa8;
          local_24 = in_stack_ffffffac;
          local_20 = in_stack_ffffffb0;
          cosx((f80)CONCAT28(0xe90,CONCAT44(&local_68,local_60 + 8)),
               (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)));
        }
        goto LAB_0005c580;
      }
    }
    uVar5 = rem_pio2l__func_36((f80)CONCAT28((short)uVar7,CONCAT44(local_60 + 8,&local_68)),y);
    uVar6 = SUB42(auStack_48,0);
    switch(uVar5 & 3) {
    case 0:
      cosx((f80)CONCAT28(uVar6,CONCAT44(local_60 + 8,&local_28)),
           (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)));
      break;
    case 1:
      sinx((f80)CONCAT28(uVar6,CONCAT44(local_60 + 8,&local_28)),
           (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)),
           in_stack_ffffffb4);
      local_20 = local_20 ^ 0x8000;
      break;
    case 2:
      cosx((f80)CONCAT28(uVar6,CONCAT44(local_60 + 8,&local_28)),
           (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)));
      local_20 = local_20 ^ 0x8000;
      break;
    case 3:
      sinx((f80)CONCAT28(uVar6,CONCAT44(local_60 + 8,&local_28)),
           (f80)CONCAT28(in_stack_ffffffb0,CONCAT44(in_stack_ffffffac,in_stack_ffffffa8)),
           in_stack_ffffffb4);
    }
  }
LAB_0005c580:
  puVar4[1] = local_24;
  *puVar4 = local_28;
  *(ushort *)(puVar4 + 2) = local_20;
  return;
}

