
void __trunctfxf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  ushort uVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint in_stack_00000010;
  uint in_stack_00000014;
  
  uVar4 = a.hi._4_4_;
  iVar10 = (int)a.hi;
  puVar8 = (uint *)a.lo;
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar3 = in_stack_00000014 & 0x7fffffff;
  bVar1 = 0x7fff0000 < uVar3;
  if ((uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = in_stack_00000010 != 0;
  }
  bVar2 = uVar4 != 0;
  if (uVar4 == 0) {
    bVar2 = iVar10 != 0;
  }
  uVar6 = 0x7fff;
  if (in_stack_00000010 == 0 && (uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = bVar2;
  }
  uVar11 = uVar4 >> 0x11 | in_stack_00000010 << 0xf;
  uVar9 = in_stack_00000014 << 0xf | in_stack_00000010 >> 0x11 | 0x80000000;
  if (!bVar1) {
                    /* Unresolved local var: u128 round_bits@[???] */
    uVar12 = uVar4 & 0x1ffff ^ 0x10000;
    bVar1 = 0x10000 < (uVar4 & 0x1ffff);
    if (uVar12 == 0) {
      bVar1 = iVar10 != 0;
    }
    uVar7 = uVar3 >> 0x10;
    uVar6 = (ushort)(uVar3 >> 0x10);
    if (bVar1) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar11 = uVar11 + 1;
      uVar3 = uVar9 + (uVar11 == 0);
      uVar9 = 0x80000000;
      if (uVar11 != 0 || uVar3 != 0) {
        uVar9 = 0;
      }
      uVar9 = uVar9 | uVar3;
      uVar7 = (uVar11 == 0 && uVar3 == 0) + uVar7;
      uVar6 = (ushort)uVar7;
    }
    else if (iVar10 == 0 && uVar12 == 0) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar12 = uVar11 + (uVar4 >> 0x11 & 1);
      uVar4 = (uint)(uVar12 < uVar11);
      uVar11 = uVar9 + uVar4;
      uVar3 = (uint)(uVar11 < uVar9);
      if (uVar4 == 0) {
        uVar3 = 0;
      }
      uVar9 = 0;
      if (uVar3 != 0) {
        uVar9 = 0x80000000;
      }
      uVar7 = uVar3 + uVar7;
      uVar6 = (ushort)uVar7;
      uVar9 = uVar9 | uVar11;
      uVar11 = uVar12;
    }
    if (uVar7 == 0) {
      uVar9 = uVar9 & 0x7fffffff;
      uVar6 = 0;
    }
  }
  uVar5 = 0x8000;
  *puVar8 = uVar11;
  puVar8[1] = uVar9;
  if (-1 < (int)in_stack_00000014) {
    uVar5 = 0;
  }
  *(ushort *)(puVar8 + 2) = uVar6 | uVar5;
  return;
}

