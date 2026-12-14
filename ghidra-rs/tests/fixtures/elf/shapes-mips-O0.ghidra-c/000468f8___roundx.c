
void __roundx(compiler_rt_f80__struct_2_Abi x)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  ushort uVar4;
  ushort uVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int local_20;
  uint local_1c;
  uint local_18;
  uint local_14;
  
  puVar7 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u128 abs_result@[???] */
  round_f128();
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar5 = 0x7fff;
  uVar3 = local_14 & 0x7fffffff;
  bVar2 = local_1c != 0;
  if (local_1c == 0) {
    bVar2 = local_20 != 0;
  }
  bVar1 = 0x7fff0000 < uVar3;
  if ((uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = local_18 != 0;
  }
  if (local_18 == 0 && (uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = bVar2;
  }
  uVar11 = local_1c >> 0x11 | local_18 << 0xf;
  uVar8 = local_14 << 0xf | local_18 >> 0x11 | 0x80000000;
  if (!bVar1) {
                    /* Unresolved local var: u128 round_bits@[???] */
    uVar10 = local_1c & 0x1ffff ^ 0x10000;
    bVar2 = 0x10000 < (local_1c & 0x1ffff);
    if (uVar10 == 0) {
      bVar2 = local_20 != 0;
    }
    uVar6 = uVar3 >> 0x10;
    uVar5 = (ushort)(uVar3 >> 0x10);
    if (bVar2) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar11 = uVar11 + 1;
      uVar3 = uVar8 + (uVar11 == 0);
      uVar8 = 0x80000000;
      if (uVar11 != 0 || uVar3 != 0) {
        uVar8 = 0;
      }
      uVar8 = uVar8 | uVar3;
      uVar6 = (uVar11 == 0 && uVar3 == 0) + uVar6;
      uVar5 = (ushort)uVar6;
    }
    else if (local_20 == 0 && uVar10 == 0) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar10 = uVar11 + (local_1c >> 0x11 & 1);
      uVar11 = (uint)(uVar10 < uVar11);
      uVar9 = uVar8 + uVar11;
      uVar3 = (uint)(uVar9 < uVar8);
      if (uVar11 == 0) {
        uVar3 = 0;
      }
      uVar8 = 0;
      if (uVar3 != 0) {
        uVar8 = 0x80000000;
      }
      uVar6 = uVar3 + uVar6;
      uVar5 = (ushort)uVar6;
      uVar8 = uVar8 | uVar9;
      uVar11 = uVar10;
    }
    if (uVar6 == 0) {
      uVar8 = uVar8 & 0x7fffffff;
      uVar5 = 0;
    }
  }
  uVar4 = 0x8000;
  *puVar7 = uVar11;
  puVar7[1] = uVar8;
  if (-1 < (int)local_14) {
    uVar4 = 0;
  }
  *(ushort *)(puVar7 + 2) = uVar5 | uVar4;
  return;
}

