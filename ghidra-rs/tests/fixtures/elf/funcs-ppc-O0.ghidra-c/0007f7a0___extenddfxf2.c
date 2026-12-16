
/* WARNING: Unknown calling convention */

compiler_rt_f80__struct_2_Abi * __extenddfxf2(f64 a)

{
  int iVar1;
  uint uVar2;
  compiler_rt_f80__struct_2_Abi *in__r3;
  ulonglong uVar3;
  uint uVar4;
  uint uVar5;
  longlong lVar6;
  int iVar7;
  ushort uVar8;
  uint local_10;
  uint uStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: math.F80 dst@[???] */
  uVar3 = (ulonglong)local_10 & 0x7fffffff;
  uStack_c = SUB84(a,0);
  uVar4 = local_10 >> 0x14 & 0x7ff;
  if ((uVar3 - 0x100000 & 0xffffffff) >> 0x15 < 0x3ff) {
    uVar8 = (short)uVar4 + 0x3c00;
    iVar7 = uStack_c << 0xb;
    uVar4 = (uint)(uVar3 << 0xb) | uStack_c >> 0x15 | 0x80000000;
  }
  else if (uVar4 < 0x7ff) {
    if (((ulonglong)a & 0xffffffff) == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      uVar4 = 0;
      iVar7 = 0;
      uVar8 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar5 = (uint)uVar3;
      if (((ulonglong)a & 0x7fffffff00000000) == 0) {
        lVar6 = LZCOUNT(uStack_c) + 0x20;
      }
      else {
        lVar6 = LZCOUNT(uVar5);
      }
      uVar3 = lVar6 + 0x75U & 0x7f;
      iVar1 = (int)uVar3;
      uVar2 = 0x34U - iVar1 & 0xffff;
      iVar7 = uStack_c << (iVar1 + 0xbU & 0x3f);
      uVar4 = uVar5 << (iVar1 + 0xbU & 0x3f) | uStack_c >> (0x15U - iVar1 & 0x3f) |
              uStack_c << (iVar1 - 0x15U & 0x3f) | 0x80000000;
      uVar8 = ((ushort)(uStack_c >> (0x34U - iVar1 & 0x3f)) |
               (ushort)(uVar5 << (0x20 - uVar2 & 0x3f)) | (ushort)(uVar5 >> (uVar2 - 0x20 & 0x3f)))
              ^ 1 | 0x3c01U - (short)uVar3;
    }
  }
  else {
    iVar7 = uStack_c << 0xb;
    uVar4 = (uint)(uVar3 << 0xb) | uStack_c >> 0x15 | 0x80000000;
    uVar8 = 0x7fff;
  }
  *(uint *)&in__r3->mantissa = uVar4;
  *(int *)((int)&in__r3->mantissa + 4) = iVar7;
  in__r3->exponent = uVar8 | (ushort)((ulonglong)a >> 0x30) & 0x8000;
  return in__r3;
}

