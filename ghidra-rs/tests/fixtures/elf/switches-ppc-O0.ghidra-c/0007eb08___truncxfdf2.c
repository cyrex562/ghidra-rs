
f64 __truncxfdf2(compiler_rt_f80__struct_2_Abi *a)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong in_r4;
  uint uVar4;
  ulonglong in_r5;
  ulonglong uVar5;
  uint uVar6;
  bool bVar7;
  
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 abs_result@[???]
                       Unresolved local var: u64 result@[???] */
  uVar1 = in_r5 & 0x7fff;
  uVar6 = (uint)a & 0x7fffffff;
  if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar1 = (in_r4 & 0xffffffff) >> 0xb;
    uVar5 = (ZEXT48(a) & 0x7ff) << 0x15 | uVar1;
    uVar3 = (uint)((in_r5 & 0xfff) << 0x14) | (uint)((ZEXT48(a) & 0x7fffffff) >> 0xb);
    if (0x400 < (in_r4 & 0x7ff)) {
      uVar3 = uVar3 + 0x40000000 + (uint)(0xfffffffffffffffe < uVar5);
      goto LAB_0007ebc0;
    }
    uVar3 = uVar3 + 0x40000000;
    if ((in_r4 & 0x7ff) != 0x400) goto LAB_0007ebc0;
    bVar7 = CARRY8(uVar5,uVar1 & 1);
  }
  else {
    if ((uVar1 == 0x7fff) && (in_r4 != 0 || ((uint)a & 0x7fffffff) != 0)) {
      uVar3 = (uint)a >> 0xb | 0x7ff80000;
      goto LAB_0007ebc0;
    }
    if (0x43fe < uVar1) {
      uVar3 = 0x7ff00000;
      goto LAB_0007ebc0;
    }
    uVar3 = 0;
                    /* Unresolved local var: u16 shift@[???] */
    if (uVar1 < 0x3bc1) goto LAB_0007ebc0;
                    /* Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
    uVar3 = -(int)in_r5 & 0x3f;
    uVar4 = (uint)in_r4;
    uVar2 = uVar4 >> uVar3 | uVar6 << (0x20 - uVar3 & 0x3f) | uVar6 >> (uVar3 - 0x20 & 0x3f);
    uVar1 = (ulonglong)(uVar2 >> 0xb);
    uVar2 = uVar2 & 0x7ff |
            (uint)(uVar4 << uVar3 != 0 ||
                  ((uVar6 << uVar3 != 0 || uVar4 >> (0x20 - uVar3 & 0x3f) != 0) ||
                  uVar4 << (uVar3 - 0x20 & 0x3f) != 0));
    uVar5 = ((ulonglong)(uVar6 >> uVar3) & 0x7ff) << 0x15 | uVar1;
    uVar3 = (uVar6 >> uVar3) >> 0xb;
    if (uVar2 < 0x401) {
      if (uVar2 != 0x400) goto LAB_0007ebc0;
      bVar7 = CARRY8(uVar1 & 1,uVar5);
    }
    else {
      bVar7 = 0xfffffffffffffffe < uVar5;
    }
  }
  uVar3 = uVar3 + bVar7;
LAB_0007ebc0:
  uVar6 = (uint)((in_r5 & 0xffffffff) << 0x10);
  return (f64)(CONCAT44(uVar3 | uVar6 & 0x80000000,uVar6) & 0xffffffff80000000);
}

