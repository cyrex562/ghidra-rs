
/* WARNING: Removing unreachable block (ram,0x0004dd68) */
/* WARNING: Removing unreachable block (ram,0x0004dd80) */
/* WARNING: Removing unreachable block (ram,0x0004dd84) */
/* WARNING: Removing unreachable block (ram,0x0004dd94) */
/* WARNING: Removing unreachable block (ram,0x0004dd98) */
/* WARNING: Removing unreachable block (ram,0x0004ddd0) */
/* WARNING: Removing unreachable block (ram,0x0004ddac) */
/* WARNING: Removing unreachable block (ram,0x0004ddb4) */
/* WARNING: Removing unreachable block (ram,0x0004ddc0) */
/* WARNING: Removing unreachable block (ram,0x0004dddc) */
/* WARNING: Removing unreachable block (ram,0x0004ddec) */

i32 rem_pio2l__func_33(f128 *x,f128 (*y) [2])

{
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  uint uVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  int iVar12;
  int iVar13;
  uint uVar14;
  double dVar15;
  f64 a;
  i64 iVar16;
  uint local_b0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_ac;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a8;
  undefined4 local_a4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_9c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_98;
  double local_90;
  double local_88;
  double local_80;
  double local_78;
  double local_70;
  compiler_rt_f128__struct_0_Abi__struct_1 local_68;
  double local_58;
  
                    /* Unresolved local var: f64[5] tx@[???]
                       Unresolved local var: f64[3] ty@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: f128 z@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 r@[???] */
  pcVar1 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)x;
  local_ac = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4);
  local_b0 = (uint)pcVar1 & 0x7fffffff;
  uVar10 = (uint)pcVar1 >> 0x10 & 0x7fff;
  if (local_b0 < 0x402c921f) {
                    /* Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ey@[???] */
    pcVar8 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8);
    pcVar7 = local_ac;
    pcVar1 = __multf3(pcVar1,local_ac,pcVar8);
    pcVar1 = __addtf3(pcVar1,pcVar7,pcVar8);
    pcVar2 = __subtf3(pcVar1,pcVar7,pcVar8);
                    /* Unresolved local var: i64 q@[???] */
    iVar16 = __fixtfdi(pcVar2);
    uVar14 = (uint)iVar16 & 0x7fffffff;
    __multf3(pcVar2,pcVar7,pcVar8);
    pcVar9 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4);
    iVar13 = *(int *)((int)x + 0xc);
    pcVar11 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8);
    pcVar1 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)x,pcVar9,pcVar11);
    __multf3(pcVar2,pcVar7,pcVar8);
    pcVar6 = pcVar9;
    pcVar3 = __subtf3(pcVar1,pcVar9,pcVar11);
    cVar4 = __cmptf2(pcVar3,pcVar6);
    if (cVar4 < eq) {
      uVar14 = uVar14 - 1;
      pcVar2 = __subtf3(pcVar2,pcVar7,pcVar8);
LAB_0004e16c:
      __multf3(pcVar2,pcVar7,pcVar8);
      pcVar9 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4);
      iVar13 = *(int *)((int)x + 0xc);
      pcVar11 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8);
      pcVar1 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)x,pcVar9,pcVar11);
      __multf3(pcVar2,pcVar7,pcVar8);
    }
    else {
      pcVar6 = pcVar9;
      pcVar3 = __subtf3(pcVar1,pcVar9,pcVar11);
      cVar4 = __getf2(pcVar3,pcVar6);
      if (eq < cVar4) {
        uVar14 = uVar14 + 1;
        pcVar2 = __addtf3(pcVar2,pcVar7,pcVar8);
        goto LAB_0004e16c;
      }
    }
    pcVar6 = pcVar9;
    iVar12 = iVar13;
    pcVar3 = pcVar11;
    pcVar5 = __subtf3(pcVar1,pcVar9,pcVar11);
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = pcVar6;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)*y = pcVar5;
    *(int *)((int)*y + 0xc) = iVar12;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = pcVar3;
    if (0x33 < (int)(uVar10 - ((uint)pcVar5 >> 0x10 & 0x7fff))) {
                    /* Unresolved local var: i32 ey2@[???] */
      __multf3(pcVar2,pcVar7,pcVar8);
      pcVar5 = pcVar9;
      b = pcVar11;
      __return_storage_ptr__ = __subtf3(pcVar1,pcVar9,pcVar11);
      pcVar6 = pcVar7;
      pcVar3 = pcVar8;
      __return_storage_ptr___00 = __multf3(pcVar2,pcVar7,pcVar8);
      pcVar1 = __subtf3(pcVar1,pcVar9,pcVar11);
      __subtf3(pcVar1,pcVar9,pcVar11);
      __subtf3(__return_storage_ptr___00,pcVar6,pcVar3);
      pcVar1 = pcVar5;
      iVar12 = iVar13;
      pcVar9 = b;
      pcVar6 = __subtf3(__return_storage_ptr__,pcVar5,b);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = pcVar1;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)*y = pcVar6;
      *(int *)((int)*y + 0xc) = iVar12;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = pcVar9;
      pcVar9 = pcVar5;
      pcVar11 = b;
      if ((int)(uVar10 - ((uint)pcVar6 >> 0x10 & 0x7fff)) < 0x78) {
        pcVar1 = __return_storage_ptr__;
      }
      else {
        __multf3(pcVar2,pcVar7,pcVar8);
        pcVar1 = __subtf3(__return_storage_ptr__,pcVar5,b);
        pcVar6 = __multf3(pcVar2,pcVar7,pcVar8);
        pcVar2 = __subtf3(__return_storage_ptr__,pcVar5,b);
        __subtf3(pcVar2,pcVar5,b);
        __subtf3(pcVar6,pcVar7,pcVar8);
        pcVar8 = pcVar9;
        iVar12 = iVar13;
        pcVar6 = pcVar11;
        pcVar7 = __subtf3(pcVar1,pcVar9,pcVar11);
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = pcVar8;
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)*y = pcVar7;
        *(int *)((int)*y + 0xc) = iVar12;
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = pcVar6;
      }
    }
    pcVar1 = __subtf3(pcVar1,pcVar9,pcVar11);
    pcVar1 = __subtf3(pcVar1,pcVar9,pcVar11);
  }
  else {
    local_a4 = *(undefined4 *)((int)x + 0xc);
    local_a8 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8);
    if (uVar10 == 0x7fff) {
      pcVar1 = __subtf3(pcVar1,local_ac,local_a8);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)*y = pcVar1;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)(*y + 1) = pcVar1;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = local_ac;
      *(undefined4 *)((int)*y + 0xc) = local_a4;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = local_a8;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 0x14) = local_ac;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 0x18) = local_a8;
      *(undefined4 *)((int)*y + 0x1c) = local_a4;
      return 0;
    }
    ldexp__func_39((f128 *)&local_a0,(i32)&local_b0);
    uVar14 = __fixtfsi(local_a0);
    dVar15 = 4503601774854144.0;
    local_90 = (double)CONCAT44(0x43300000,uVar14 ^ 0x80000000) - 4503601774854144.0;
    __extenddftf2((f64)local_90);
    pcVar9 = local_9c;
    pcVar11 = local_98;
    pcVar8 = __subtf3(local_a0,local_9c,local_98);
    pcVar8 = __multf3(pcVar8,pcVar9,pcVar11);
    uVar14 = __fixtfsi(pcVar8);
    local_88 = (double)CONCAT44(0x43300000,uVar14 ^ 0x80000000) - dVar15;
    __extenddftf2((f64)local_88);
    pcVar8 = __subtf3(pcVar8,pcVar9,pcVar11);
    pcVar8 = __multf3(pcVar8,pcVar9,pcVar11);
    uVar14 = __fixtfsi(pcVar8);
    local_80 = (double)CONCAT44(0x43300000,uVar14 ^ 0x80000000) - dVar15;
    __extenddftf2((f64)local_80);
    pcVar8 = __subtf3(pcVar8,pcVar9,pcVar11);
    pcVar8 = __multf3(pcVar8,pcVar9,pcVar11);
    uVar14 = __fixtfsi(pcVar8);
    dVar15 = (double)CONCAT44(0x43300000,uVar14 ^ 0x80000000) - dVar15;
    local_78 = dVar15;
    __extenddftf2((f64)dVar15);
    pcVar8 = __subtf3(pcVar8,pcVar9,pcVar11);
    pcVar9 = __multf3(pcVar8,pcVar9,pcVar11);
    __trunctfdf2(pcVar9);
    pcVar9 = &local_68;
    local_70 = dVar15;
    iVar12 = 5;
    do {
      iVar13 = iVar12;
      pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)&pcVar9[-1].lo;
      iVar12 = iVar13 + -1;
    } while (*(double *)pcVar9 == 0.0);
    pcVar9 = &local_68;
    pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar10 - 0x4016);
    uVar14 = rem_pio2_large((i32)&local_90,(i32)pcVar9,(usize)pcVar11);
    dVar15 = (double)local_68.hi + (double)local_68.lo + local_58;
    a = (f64)(((double)local_68.lo + local_58) - (dVar15 - (double)local_68.hi));
    pcVar8 = __extenddftf2((f64)dVar15);
    if ((int)pcVar1 < 0) {
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = pcVar9;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = pcVar11;
      *(uint *)*y = (uint)pcVar8 ^ 0x80000000;
      *(int *)((int)*y + 0xc) = iVar13;
      pcVar1 = __extenddftf2(a);
      uVar14 = -uVar14;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 0x14) = pcVar9;
      *(int *)((int)*y + 0x1c) = iVar13;
      *(uint *)(*y + 1) = (uint)pcVar1 ^ 0x80000000;
      goto LAB_0004e080;
    }
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)*y = pcVar8;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 4) = pcVar9;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 8) = pcVar11;
    *(int *)((int)*y + 0xc) = iVar13;
    pcVar1 = __extenddftf2(a);
  }
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 0x14) = pcVar9;
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)(*y + 1) = pcVar1;
  *(int *)((int)*y + 0x1c) = iVar13;
LAB_0004e080:
  *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)*y + 0x18) = pcVar11;
  return uVar14;
}

