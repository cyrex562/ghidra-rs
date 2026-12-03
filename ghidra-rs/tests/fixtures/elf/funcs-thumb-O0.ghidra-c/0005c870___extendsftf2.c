
/* WARNING: Unknown calling convention */

void __extendsftf2(f32 a)

{
  int *in_r0;
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  f32 local_30;
  uint local_2c [3];
  
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  local_30 = (f32)ABS((float)a);
  if ((int)local_30 - 0x800000U >> 0x18 < 0x7f) {
    uVar2 = ((uint)local_30 >> 7) + 0x3f800000;
  }
  else {
    if ((uint)local_30 >> 0x17 < 0xff) {
      if (local_30 == 0.0) {
        iVar1 = 0;
        uVar3 = 0;
        uVar8 = 0;
        uVar2 = 0;
      }
      else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
        uVar7 = LZCOUNT(local_30) + 0x38U & 0x3f;
        local_2c[2] = 0;
        uVar8 = uVar7 + 0x59;
        local_2c[1] = 0;
        uVar6 = uVar8 & 0x1f;
        local_2c[0] = 0;
        uVar2 = uVar6 ^ 0x1f;
        iVar1 = -(uVar8 >> 3 & 0xc);
        uVar4 = *(uint *)((int)local_2c + iVar1 + -4);
        uVar5 = *(uint *)((int)local_2c + iVar1 + 4);
        uVar3 = *(uint *)((int)local_2c + iVar1) << uVar6 | (uVar4 >> 1) >> uVar2;
        uVar8 = uVar5 << uVar6 | (*(uint *)((int)local_2c + iVar1) >> 1) >> uVar2;
        uVar2 = (*(int *)((int)local_2c + iVar1 + 8) << uVar6 | (uVar5 >> 1) >> uVar2) ^ 0x10000 |
                (0x3f81 - uVar7) * 0x10000;
        iVar1 = uVar4 << uVar6;
      }
      goto LAB_0005c8c4;
    }
    uVar2 = (uint)local_30 >> 7 | 0x7fff0000;
  }
  uVar8 = (int)a << 0x19;
  iVar1 = 0;
  uVar3 = 0;
LAB_0005c8c4:
  *in_r0 = iVar1;
  in_r0[1] = uVar3;
  in_r0[2] = uVar8;
  in_r0[3] = uVar2 | (uint)a & 0x80000000;
  return;
}

