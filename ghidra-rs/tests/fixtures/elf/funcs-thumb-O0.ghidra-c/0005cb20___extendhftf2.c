
/* WARNING: Unknown calling convention */

void __extendhftf2(f16 a)

{
  int iVar1;
  int *in_r0;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_30 [4];
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u128 absResult@[???] */
  local_30[0] = (ushort)a & 0x7fff;
  if ((local_30[0] - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar3 = local_30[0] * 0x40 + 0x3ff00000;
  }
  else {
    if (local_30[0] < 0x7c00) {
      if (ABS(a) == FLOAT_UNKNOWN) {
        iVar4 = 0;
        uVar8 = 0;
        uVar2 = 0;
        uVar3 = 0;
      }
      else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
        uVar7 = LZCOUNT(local_30[0] << 0x10) + 0x1bU & 0x1f;
        uVar2 = uVar7 + 0x66;
        local_30[3] = 0;
        uVar6 = uVar2 & 0x1f;
        local_30[2] = 0;
        local_30[1] = 0;
        uVar3 = uVar6 ^ 0x1f;
        iVar1 = -(uVar2 >> 3 & 0xc);
        uVar2 = *(uint *)((int)local_30 + iVar1 + 4);
        uVar5 = *(uint *)((int)local_30 + iVar1 + 8);
        iVar4 = *(uint *)((int)local_30 + iVar1) << uVar6;
        uVar8 = uVar2 << uVar6 | (*(uint *)((int)local_30 + iVar1) >> 1) >> uVar3;
        uVar2 = uVar5 << uVar6 | (uVar2 >> 1) >> uVar3;
        uVar3 = (*(int *)((int)local_30 + iVar1 + 0xc) << uVar6 | (uVar5 >> 1) >> uVar3) ^ 0x10000 |
                (0x3ff1 - uVar7) * 0x10000;
      }
      goto LAB_0005cb7c;
    }
    uVar3 = local_30[0] << 6 | 0x7fff0000;
  }
  iVar4 = 0;
  uVar8 = 0;
  uVar2 = 0;
LAB_0005cb7c:
  *in_r0 = iVar4;
  in_r0[1] = uVar8;
  in_r0[2] = uVar2;
  in_r0[3] = uVar3 | ((ushort)a & 0x8000) << 0x10;
  return;
}

