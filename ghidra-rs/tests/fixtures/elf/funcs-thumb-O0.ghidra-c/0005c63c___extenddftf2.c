
/* WARNING: Unknown calling convention */

void __extenddftf2(f64 a)

{
  int iVar1;
  longlong lVar2;
  int *in_r0;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint local_30 [4];
  
  local_30[0] = SUB84(a,0);
  uVar9 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  local_30[1] = uVar9 & 0x7fffffff;
  if (local_30[1] - 0x100000 < 0x7fe00000) {
    uVar5 = (local_30[1] >> 4) + 0x3c000000;
  }
  else {
    if (local_30[1] < 0x7ff00000) {
      if (local_30[0] == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
        iVar3 = 0;
        lVar2 = 0;
        uVar5 = 0;
      }
      else {
                    /* Unresolved local var: u32 resultExponent@[???] */
        local_30[3] = 0;
        local_30[2] = 0;
        iVar4 = LZCOUNT(local_30[0]) + 0x20;
        if (((ulonglong)a & 0x7fffffff00000000) != 0) {
          iVar4 = LZCOUNT(local_30[1]);
        }
        uVar8 = iVar4 + 0x31U & 0x1f;
        iVar1 = -(iVar4 + 0x31U >> 3 & 0xc);
        uVar5 = *(uint *)((int)local_30 + iVar1 + 4);
        uVar7 = *(uint *)((int)local_30 + iVar1 + 8);
        uVar6 = uVar8 ^ 0x1f;
        lVar2 = CONCAT44(uVar7 << uVar8 | (uVar5 >> 1) >> uVar6,
                         uVar5 << uVar8 | (*(uint *)((int)local_30 + iVar1) >> 1) >> uVar6);
        iVar3 = *(uint *)((int)local_30 + iVar1) << uVar8;
        uVar5 = (*(int *)((int)local_30 + iVar1 + 0xc) << uVar8 | (uVar7 >> 1) >> uVar6) ^ 0x10000 |
                (0x3c01 - (iVar4 + 0x75U & 0x7f)) * 0x10000;
      }
      goto LAB_0005c69c;
    }
    uVar5 = local_30[1] >> 4 | 0x7fff0000;
  }
  lVar2 = (longlong)a << 0x1c;
  iVar3 = 0;
LAB_0005c69c:
  *in_r0 = iVar3;
  *(longlong *)(in_r0 + 1) = lVar2;
  in_r0[3] = uVar5 | uVar9 & 0x80000000;
  return;
}

