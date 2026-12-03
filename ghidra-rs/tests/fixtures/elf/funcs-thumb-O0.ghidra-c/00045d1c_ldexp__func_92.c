
f32 ldexp__func_92(f32 x,i32 n)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  f32 fVar9;
  undefined4 in_s1;
  ulonglong uVar10;
  undefined8 uVar11;
  undefined4 in_s3;
  
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar10 = CONCAT44(in_s1,x);
  if ((NAN((float)x)) || (0xfe < (uint)ABS((float)x) >> 0x17)) goto LAB_00045e34;
  uVar7 = (uint)ABS((float)x) >> 0x17;
  if ((uint)ABS((float)x) >> 0x17 == 0) {
    uVar7 = 8 - LZCOUNT((int)x << 1);
  }
  fVar9 = (f32)((uint)x & 0x80000000);
  if (n < 0) {
    if (n <= (int)-uVar7) {
                    /* Unresolved local var: u32 result@[???]
                       Unresolved local var: u5 shift@[???] */
      if (n < (int)(-0x17 - uVar7)) {
        return fVar9;
      }
      bVar2 = SUB41(x,0);
      bVar3 = (byte)((uint)x >> 8);
      bVar4 = (byte)((uint)x >> 0x10);
      bVar1 = (byte)((uint)x >> 0x18);
      uVar6 = (uint)x & 0x7fffff;
      iVar5 = 1 - (n + uVar7);
      if (0 < (int)uVar7) {
        uVar6 = uVar6 | 0x800000;
      }
      if (-n < iVar5) {
        iVar5 = -n;
      }
      uVar8 = 0xffffffff;
      uVar7 = iVar5 - 1U & 0x1f;
      if (LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) << 1
                                  | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) <<
                                1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                  (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) << 1
                                  | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) <<
                                1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                  (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) << 1
                                  | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) <<
                                1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                  (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) << 1
                                  | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) <<
                                1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) == uVar7) {
        uVar8 = 0xfffffffe;
      }
      return (f32)(uVar8 & (uVar6 >> uVar7) + 1 >> 1 | (uint)fVar9);
    }
LAB_00045db4:
    uVar7 = (int)x + n * 0x800000;
  }
  else {
    if ((int)(0xfe - uVar7) < n) {
      uVar11 = VectorBitwiseInsertIfFalse(uVar10,CONCAT44(in_s3,DAT_00045e38),0x8000000080000000);
      return (f32)uVar11;
    }
    if ((int)(uVar7 + n) < 1) {
      uVar7 = (uint)fVar9 | (int)x << (n & 0xffU);
    }
    else {
      if (0 < (int)uVar7) goto LAB_00045db4;
                    /* Unresolved local var: u32 result@[???] */
      uVar7 = (int)x << (1 - uVar7 & 0xff) & 0x7fffffU | (uVar7 + n) * 0x800000 | (uint)fVar9;
    }
  }
  uVar10 = (ulonglong)uVar7;
LAB_00045e34:
  return (f32)uVar10;
}

