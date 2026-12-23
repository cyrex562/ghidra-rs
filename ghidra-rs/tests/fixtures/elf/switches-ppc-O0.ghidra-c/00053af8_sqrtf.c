
/* WARNING: Unknown calling convention */

f32 sqrtf(f32 x)

{
  ulonglong uVar1;
  float fVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined4 in_f1;
  double dVar8;
  
  dVar8 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 m@[???]
                       Unresolved local var: u32 d@[???]
                       Unresolved local var: u32 r@[???]
                       Unresolved local var: u32 s@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 d1@[???]
                       Unresolved local var: u32 d2@[???]
                       Unresolved local var: f32 y@[???]
                       Unresolved local var: f32 t@[???] */
  fVar2 = (float)dVar8;
  uVar1 = (ulonglong)(uint)fVar2;
  if (0x80 < (uVar1 - 0x7f800000 & 0xffffffff) >> 0x18) {
LAB_00053b7c:
    if ((uVar1 & 0x800000) == 0) {
      uVar3 = (uVar1 & 0xffffff) << 8 | 0x80000000;
    }
    else {
      uVar3 = (uVar1 & 0xffffff) << 7;
    }
    lVar4 = (ulonglong)*(ushort *)(__anon_637540607 + ((uint)(uVar1 >> 0x10) & 0xfe)) * 0x10000;
    uVar1 = uVar3 * lVar4 >> 0x20;
    uVar7 = -(uVar1 * lVar4 >> 0x20) - 0x40000000;
    lVar5 = (uVar1 * (uVar7 & 0xffffffff) >> 0x20 & 0x7fffffff) * 2;
    uVar1 = ((lVar5 * (-(lVar5 * ((uVar7 & 0xffffffff) * lVar4 >> 0x20 & 0x7fffffff) * 2 >> 0x20) -
                       0x40000000 & 0xffffffff) >> 0x20) - 1 & 0xffffffff) >> 6;
    lVar4 = (longlong)(int)uVar1 * (longlong)(int)uVar1 + (uVar3 & 0xffff) * -0x10000 + uVar1;
    lVar5 = uVar1 + lVar4;
    lVar6 = lVar5 + 1;
    return (f32)((uint)((lVar6 - (lVar5 + (ulonglong)(lVar6 == 0)) & 0xffffffff) << 0x18) &
                 0x1000000 | ((uint)lVar6 ^ (uint)lVar4) & 0x80000000);
  }
  if ((dVar8 != 0.0) && (uVar1 != 0x7f800000)) {
    if (uVar1 < 0x7f800001) {
      uVar1 = (ulonglong)(uint)(float)(dVar8 * 8388608.0) - 0xb800000;
      goto LAB_00053b7c;
    }
    fVar2 = 9.18355e-41;
  }
  return (f32)fVar2;
}

