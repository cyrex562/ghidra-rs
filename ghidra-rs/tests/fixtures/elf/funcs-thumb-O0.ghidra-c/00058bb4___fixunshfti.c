
/* WARNING: Unknown calling convention */

void __fixunshfti(f16 a)

{
  int iVar1;
  uint *in_r0;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_30 [4];
  
  uVar8 = 0;
  uVar7 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u128 result@[???] */
  uVar5 = ((ushort)a & 0x7fff) >> 10;
  if ((short)a < 0) {
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
    uVar3 = 0;
    uVar2 = 0;
    if (0xe < uVar5) {
      if (uVar5 == 0x1f) {
        uVar7 = 0xffffffff;
        uVar3 = 0xffffffff;
        uVar2 = 0xffffffff;
        uVar8 = 0xffffffff;
      }
      else if (uVar5 < 0x19) {
        uVar7 = ((ushort)a & 0x3ff | 0x400) >> (9 - ((ushort)a >> 10) & 0xf);
        uVar2 = 0;
      }
      else {
        local_30[3] = 0;
        local_30[0] = (ushort)a & 0x3ff | 0x400;
        uVar7 = ((ushort)a >> 10) + 0x67;
        local_30[2] = 0;
        local_30[1] = 0;
        uVar5 = uVar7 & 0x1f;
        uVar6 = uVar5 ^ 0x1f;
        iVar1 = -(uVar7 >> 3 & 0xc);
        uVar2 = *(uint *)((int)local_30 + iVar1 + 4);
        uVar4 = *(uint *)((int)local_30 + iVar1 + 8);
        uVar7 = *(uint *)((int)local_30 + iVar1) << uVar5;
        uVar3 = uVar2 << uVar5 | (*(uint *)((int)local_30 + iVar1) >> 1) >> uVar6;
        uVar8 = *(int *)((int)local_30 + iVar1 + 0xc) << uVar5 | (uVar4 >> 1) >> uVar6;
        uVar2 = uVar4 << uVar5 | (uVar2 >> 1) >> uVar6;
      }
    }
  }
  *in_r0 = uVar7;
  in_r0[1] = uVar3;
  in_r0[2] = uVar2;
  in_r0[3] = uVar8;
  return;
}

