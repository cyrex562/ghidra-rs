
void __cosx(compiler_rt_f80__struct_2_Abi x)

{
  undefined4 *puVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  f80 in_q0;
  f80 in_q1;
  uint in_stack_00000000;
  uint local_80;
  uint local_7c;
  ushort local_78;
  uint local_50;
  uint local_4c;
  ushort local_48;
  uint local_40;
  uint local_3c;
  ushort local_38;
  undefined4 local_30;
  undefined4 local_2c;
  ushort local_28;
  
  local_7c = x._12_4_;
  local_80 = x._8_4_;
  puVar1 = (undefined4 *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_78 = (ushort)in_stack_00000000;
                    /* Unresolved local var: f80[2] y@[DW_OP_breg13(sp): +32]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = in_stack_00000000 & 0x7fff;
  if (uVar2 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_38 = local_78 ^ 0x8000;
    local_50 = local_80;
    local_4c = local_7c;
    local_48 = local_78;
LAB_00047398:
    local_40 = local_80;
    local_3c = local_7c;
    add_f80(in_q0,in_q1);
LAB_000473a8:
    *puVar1 = local_30;
    puVar1[1] = local_2c;
    *(ushort *)(puVar1 + 2) = local_28;
    return;
  }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar3 = local_80 ^ 0x2168c235 | local_7c ^ 0xc90fdaa2;
  bVar4 = uVar3 == 0;
  if (bVar4) {
    uVar3 = 0x3ffe;
  }
                    /* Unresolved local var: u80 b_fraction@[???] */
  if ((!bVar4 || uVar2 != uVar3) &&
     (uVar2 < 0x3fff &&
      (uint)(0xc90fdaa2 < local_7c || local_7c + 0x36f0255e < (uint)(0x2168c234 < local_80)) <=
      uVar2 - 0x3ffe)) {
    if (0x3fbe < uVar2) {
      cosx(in_q0);
      goto LAB_000473a8;
    }
    local_4c = 0x80000000;
    local_50 = 0;
    local_48 = 0x3fff;
    local_38 = local_78;
    goto LAB_00047398;
  }
  uVar2 = rem_pio2l__func_45(in_q0,(f80 (*) [2])&local_80);
  switch(uVar2 & 3) {
  case 0:
    cosx(in_q0);
    goto LAB_0004750c;
  case 1:
    sinx(in_q0,(i32)&local_30);
    break;
  case 2:
    cosx(in_q0);
    break;
  case 3:
    sinx(in_q0,(i32)&local_30);
    goto LAB_0004750c;
  }
  local_28 = local_28 ^ 0x8000;
LAB_0004750c:
  *puVar1 = local_30;
  puVar1[1] = local_2c;
  *(ushort *)(puVar1 + 2) = local_28;
  return;
}

