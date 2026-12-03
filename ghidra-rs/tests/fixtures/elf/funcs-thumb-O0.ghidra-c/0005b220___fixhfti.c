
/* WARNING: Unknown calling convention */

void __fixhfti(f16 a)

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
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: i128 result@[???] */
  uVar3 = ((ushort)a & 0x7fff) >> 10;
  if (uVar3 < 0xf) {
    uVar4 = 0;
    uVar3 = 0;
    uVar6 = 0;
    uVar8 = 0;
  }
  else if (uVar3 == 0x1f) {
    uVar3 = (int)(short)a >> 0xf;
    uVar4 = ~uVar3;
    uVar3 = uVar3 ^ 0x7fffffff;
    uVar6 = uVar4;
    uVar8 = uVar4;
  }
  else {
    if (uVar3 < 0x19) {
      uVar8 = 0;
      uVar6 = ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
      uVar4 = 0;
      uVar3 = 0;
    }
    else {
      local_30[0] = (ushort)a & 0x3ff | 0x400;
      local_30[3] = 0;
      local_30[2] = 0;
      local_30[1] = 0;
      uVar6 = uVar3 + 0x67 & 0x1f;
      uVar7 = uVar6 ^ 0x1f;
      iVar2 = -(uVar3 + 0x67 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_30 + iVar2 + 4);
      uVar5 = *(uint *)((int)local_30 + iVar2 + 8);
      uVar8 = uVar4 << uVar6 | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar7;
      uVar3 = *(int *)((int)local_30 + iVar2 + 0xc) << uVar6 | (uVar5 >> 1) >> uVar7;
      uVar4 = uVar5 << uVar6 | (uVar4 >> 1) >> uVar7;
      uVar6 = *(uint *)((int)local_30 + iVar2) << uVar6;
    }
    if (0x7fffffff < (uint)(int)(short)a) {
      bVar9 = uVar6 == 0;
      uVar6 = -uVar6;
      bVar1 = -uVar8 < (uint)bVar9;
      uVar8 = -(uVar8 + !bVar9);
      uVar5 = -uVar4;
      uVar4 = -(uVar4 + !bVar1);
      uVar3 = -(uVar3 + (bVar1 <= uVar5));
    }
  }
  *in_r0 = uVar6;
  in_r0[1] = uVar8;
  in_r0[2] = uVar4;
  in_r0[3] = uVar3;
  return;
}

