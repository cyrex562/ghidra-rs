
void add_adjusted128(f128 a,f128 b)

{
  bool bVar1;
  uint *in_r0;
  int *piVar2;
  uint uVar3;
  uint uVar4;
  uint local_40;
  uint uStack_3c;
  uint uStack_38;
  uint local_34;
  int local_30;
  int local_2c;
  int local_28;
  uint local_24;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
  dd_add128(a,b);
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
  uVar4 = local_24 & 0x7fffffff;
  if (uVar4 < 0x7fff0000 ||
      0x7fff0000 - uVar4 < (uint)((uint)-local_28 < (uint)((uint)-local_2c < (uint)(local_30 == 0)))
     ) {
    if ((local_30 == 0 && local_28 == 0) && (local_2c == 0 && uVar4 == 0)) {
      piVar2 = (int *)(DAT_00042ea0 + 0x42e48);
      uVar4 = *(uint *)(DAT_00042ea0 + 0x42e4c);
    }
    else {
      piVar2 = (int *)(DAT_00042ea8 + 0x42e2c);
      if ((int)local_24 < 0) {
        piVar2 = (int *)(DAT_00042ea4 + 0x42e28);
      }
      uVar4 = piVar2[1];
    }
  }
  else {
    piVar2 = (int *)(DAT_00042e9c + 0x42df8);
    uVar4 = *(uint *)(DAT_00042e9c + 0x42dfc);
  }
                    /* Unresolved local var: u128 uhii@[???] */
  if ((((uVar4 & 1) == 0) || (*piVar2 != 0)) && ((local_40 & 1) == 0)) {
    uVar3 = local_40 | 1;
    uVar4 = (local_24 ^ local_34) >> 0x1e;
    bVar1 = uStack_3c < (uVar4 <= uVar3);
    *in_r0 = uVar3 - uVar4;
    in_r0[1] = uStack_3c - (uVar4 > uVar3);
    in_r0[2] = uStack_38 - (uStack_3c == 0 && !bVar1);
    in_r0[3] = local_34 - (uStack_38 == 0 && (uStack_3c != 0 || bVar1) <= uStack_38);
    return;
  }
  *in_r0 = local_40;
  in_r0[1] = uStack_3c;
  in_r0[2] = uStack_38;
  in_r0[3] = local_34;
  return;
}

