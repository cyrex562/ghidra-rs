
/* WARNING: Unknown calling convention */

f32 tanhf(f32 x)

{
  float fVar1;
  undefined4 in_f1;
  double dVar2;
  double dVar3;
  
  dVar2 = (double)CONCAT44(x,in_f1);
                    /* Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ux@[???]
                       Unresolved local var: f32 ax@[???]
                       Unresolved local var: bool sign@[???]
                       Unresolved local var: f32 t@[???] */
  dVar3 = ABS(dVar2);
  fVar1 = (float)dVar3;
  if ((uint)fVar1 < 0x3f0c9f55) {
    if ((uint)fVar1 < 0x3e82c579) {
      if (((uint)fVar1 & 0xff800000) == 0) {
        fVar1 = (float)dVar2;
      }
      else {
        expm1__func_156((f32)((ulonglong)(double)(float)(dVar3 * -2.0) >> 0x20));
        fVar1 = (float)dVar2;
      }
    }
    else {
      expm1__func_156((f32)((ulonglong)(double)(float)(dVar3 + dVar3) >> 0x20));
      fVar1 = (float)dVar2;
    }
  }
  else if ((uint)fVar1 < 0x41200001) {
    expm1__func_156((f32)((ulonglong)(double)(float)(dVar3 + dVar3) >> 0x20));
    fVar1 = (float)dVar2;
  }
  else {
    fVar1 = (float)dVar2;
  }
  return (f32)fVar1;
}

