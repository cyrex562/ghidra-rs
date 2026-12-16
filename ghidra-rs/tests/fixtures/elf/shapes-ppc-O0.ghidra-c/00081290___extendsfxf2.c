
/* WARNING: Unknown calling convention */

compiler_rt_f80__struct_2_Abi * __extendsfxf2(f32 a)

{
  float fVar1;
  int iVar2;
  ulonglong uVar3;
  compiler_rt_f80__struct_2_Abi *in__r3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  ushort uVar7;
  undefined4 in_f1;
  
  fVar1 = (float)(double)CONCAT44(a,in_f1);
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u32 a_abs@[???]
                       Unresolved local var: u16 sign@[???] */
  if ((((ulonglong)(uint)fVar1 & 0x7fffffff) - 0x800000 & 0xffffffff) >> 0x18 < 0x7f) {
    uVar7 = ((ushort)((uint)fVar1 >> 0x17) & 0xff) + 0x3f80;
    uVar5 = (int)fVar1 << 8 | 0x80000000;
    iVar4 = 0;
  }
  else if (((uint)fVar1 >> 0x17 & 0xff) < 0xff) {
    if (ABS(fVar1) == 0.0) {
      uVar5 = 0;
      iVar4 = 0;
      uVar7 = 0;
    }
    else {
      uVar6 = (uint)((ulonglong)(uint)fVar1 & 0x7fffffff);
                    /* Unresolved local var: u16 scale@[???] */
      uVar3 = LZCOUNT(uVar6) + 0x38U & 0x3f;
      iVar2 = (int)uVar3;
      iVar4 = uVar6 << (iVar2 + 0x28U & 0x3f);
      uVar5 = uVar6 >> (-iVar2 - 8U & 0x3f) | uVar6 << (iVar2 + 8U & 0x3f) | 0x80000000;
      uVar7 = (ushort)(uVar6 >> (0x17U - iVar2 & 0x3f)) ^ 1 | 0x3f81U - (short)uVar3;
    }
  }
  else {
    iVar4 = 0;
    uVar5 = (int)fVar1 << 8 | 0x80000000;
    uVar7 = 0x7fff;
  }
  *(uint *)&in__r3->mantissa = uVar5;
  *(int *)((int)&in__r3->mantissa + 4) = iVar4;
  in__r3->exponent = uVar7 | (ushort)((uint)(float)(double)CONCAT44(a,in_f1) >> 0x10) & 0x8000;
  return in__r3;
}

