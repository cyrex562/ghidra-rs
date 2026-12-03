
/* WARNING: Unknown calling convention */

void __fixunsdfti(f64 a)

{
  int iVar1;
  uint *in_r0;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
  uVar4 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u128 result@[???] */
  uVar2 = 0;
  uVar7 = 0;
  uVar5 = (uVar4 & 0x7fffffff) >> 0x14;
  if ((longlong)a < 0) {
    local_28[1] = 0;
    uVar3 = 0;
  }
  else {
    local_28[1] = 0;
    uVar3 = 0;
    if (0x3fe < uVar5) {
      if (uVar5 - 0x47f < 0xffffff80) {
        uVar7 = 0xffffffff;
        local_28[1] = 0xffffffff;
        uVar3 = 0xffffffff;
        uVar2 = 0xffffffff;
      }
      else {
        local_28[1] = uVar4 & 0xfffff | 0x100000;
        if (uVar5 < 0x433) {
          uVar2 = 0x33 - (uVar4 >> 0x14) & 0x3f;
          uVar7 = SUB84(a,0) >> uVar2 | local_28[1] << (0x20 - uVar2 & 0xff);
          uVar5 = uVar2 - 0x20;
          if (-1 < (int)uVar5) {
            uVar7 = local_28[1] >> (uVar5 & 0xff);
          }
          local_28[1] = local_28[1] >> uVar2;
          if (-1 < (int)uVar5) {
            local_28[1] = 0;
          }
          uVar2 = 0;
        }
        else {
          uVar5 = (uVar4 >> 0x14) + 0x4d;
          local_28[3] = 0;
          local_28[2] = 0;
          local_28[0] = SUB84(a,0);
          iVar1 = -(uVar5 >> 3 & 0xc);
          uVar5 = uVar5 & 0x1f;
          uVar6 = uVar5 ^ 0x1f;
          uVar3 = *(uint *)((int)local_28 + iVar1 + 4);
          uVar4 = *(uint *)((int)local_28 + iVar1 + 8);
          local_28[1] = uVar3 << uVar5 | (*(uint *)((int)local_28 + iVar1) >> 1) >> uVar6;
          uVar7 = *(uint *)((int)local_28 + iVar1) << uVar5;
          uVar2 = *(int *)((int)local_28 + iVar1 + 0xc) << uVar5 | (uVar4 >> 1) >> uVar6;
          uVar3 = uVar4 << uVar5 | (uVar3 >> 1) >> uVar6;
        }
      }
    }
  }
  *in_r0 = uVar7;
  in_r0[1] = local_28[1];
  in_r0[2] = uVar3;
  in_r0[3] = uVar2;
  return;
}

