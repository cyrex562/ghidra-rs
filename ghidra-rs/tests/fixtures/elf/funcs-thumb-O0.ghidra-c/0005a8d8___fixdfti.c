
/* WARNING: Unknown calling convention */

void __fixdfti(f64 a)

{
  bool bVar1;
  int iVar2;
  uint *in_r0;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  uint local_30 [4];
  
  uVar8 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar3 = (uVar8 & 0x7fffffff) >> 0x14;
  if (uVar3 < 0x3ff) {
    uVar3 = 0;
    uVar7 = 0;
    uVar4 = 0;
    uVar8 = 0;
  }
  else if (uVar3 - 0x47e < 0xffffff80 || uVar3 == 0x3fe) {
    uVar7 = (int)uVar8 >> 0x1f ^ 0x7fffffff;
    uVar3 = ~((int)uVar8 >> 0x1f);
    uVar4 = uVar3;
    uVar8 = uVar3;
  }
  else {
    local_30[1] = uVar8 & 0xfffff | 0x100000;
    if (uVar3 < 0x433) {
      uVar4 = 0x33 - (uVar8 >> 0x14) & 0x3f;
      uVar8 = local_30[1] >> uVar4;
      uVar3 = SUB84(a,0) >> uVar4 | local_30[1] << (0x20 - uVar4 & 0xff);
      if (-1 < (int)(uVar4 - 0x20)) {
        uVar8 = 0;
        uVar3 = local_30[1] >> (uVar4 - 0x20 & 0xff);
      }
      uVar4 = 0;
      uVar7 = 0;
    }
    else {
      local_30[3] = 0;
      local_30[2] = 0;
      uVar8 = (uVar8 >> 0x14) + 0x4d;
      local_30[0] = SUB84(a,0);
      uVar3 = uVar8 & 0x1f;
      iVar2 = -(uVar8 >> 3 & 0xc);
      uVar6 = uVar3 ^ 0x1f;
      uVar4 = *(uint *)((int)local_30 + iVar2 + 4);
      uVar5 = *(uint *)((int)local_30 + iVar2 + 8);
      uVar8 = uVar4 << uVar3 | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar6;
      uVar7 = *(int *)((int)local_30 + iVar2 + 0xc) << uVar3 | (uVar5 >> 1) >> uVar6;
      uVar4 = uVar5 << uVar3 | (uVar4 >> 1) >> uVar6;
      uVar3 = *(uint *)((int)local_30 + iVar2) << uVar3;
    }
    if (0x7fffffffffffffff < (ulonglong)a) {
      bVar9 = uVar3 == 0;
      uVar3 = -uVar3;
      bVar1 = -uVar8 < (uint)bVar9;
      uVar8 = -(uVar8 + !bVar9);
      uVar5 = -uVar4;
      uVar4 = -(uVar4 + !bVar1);
      uVar7 = -(uVar7 + (bVar1 <= uVar5));
    }
  }
  *in_r0 = uVar3;
  in_r0[1] = uVar8;
  in_r0[2] = uVar4;
  in_r0[3] = uVar7;
  return;
}

