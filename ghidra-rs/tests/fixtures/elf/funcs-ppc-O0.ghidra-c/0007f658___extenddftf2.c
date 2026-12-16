
/* WARNING: Unknown calling convention */

compiler_rt_f128__struct_0_Abi__struct_1 * __extenddftf2(f64 a)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  int local_30 [8];
  uint local_10;
  undefined4 uStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
  uStack_c = SUB84(a,0);
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  if ((((ulonglong)local_10 & 0x7fffffff) - 0x100000 & 0xffffffff) >> 0x15 < 0x3ff) {
    uVar2 = (local_10 >> 4 & 0x7ffffff) + 0x3c000000;
  }
  else if ((local_10 >> 0x14 & 0x7ff) < 0x7ff) {
    if (((ulonglong)a & 0xffffffff) == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      uVar2 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      if (((ulonglong)a & 0x7fffffff00000000) == 0) {
        lVar3 = LZCOUNT(uStack_c) + 0x20;
      }
      else {
        lVar3 = LZCOUNT((int)((ulonglong)local_10 & 0x7fffffff));
      }
      uVar1 = (uint)(lVar3 + 0x31U >> 3) & 0xc;
      uVar2 = (uint)(lVar3 + 0x31U) & 0x1f;
      uVar2 = (uint)((0x3c01 - (lVar3 + 0x75U & 0x7f) & 0xffffffff) << 0x10) |
              (*(int *)((int)local_30 + uVar1) << uVar2 |
              *(uint *)((int)local_30 + uVar1 + 4) >> (0x20 - uVar2 & 0x3f)) ^ 0x10000;
    }
  }
  else {
    uVar2 = local_10 >> 4 & 0x7ffffff | 0x7fff0000;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar2 | local_10 & 0x80000000);
}

