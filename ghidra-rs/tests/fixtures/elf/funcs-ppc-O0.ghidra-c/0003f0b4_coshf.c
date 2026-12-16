
/* WARNING: Unknown calling convention */

f32 coshf(f32 x)

{
  float fVar1;
  f32 fVar2;
  f32 x_00;
  undefined4 in_f1;
  double dVar3;
  
                    /* Unresolved local var: u32 ux@[???]
                       Unresolved local var: f32 ax@[???]
                       Unresolved local var: u32 u@[???] */
  dVar3 = ABS((double)CONCAT44(x,in_f1));
  fVar1 = (float)dVar3;
  x_00 = (f32)((ulonglong)dVar3 >> 0x20);
  if ((uint)fVar1 < 0x3f317217) {
                    /* Unresolved local var: f32 t@[???] */
    fVar2 = (f32)((uint)fVar1 >> 0x17);
    if (0x72 < (uint)fVar2) {
      fVar2 = expm1__func_156(x_00);
    }
  }
  else if ((uint)fVar1 < 0x42b17217) {
                    /* Unresolved local var: f32 t@[???] */
    expf(x_00);
    fVar2 = 9.18355e-41;
  }
  else {
                    /* Unresolved local var: u32 k@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: f32 scale@[???] */
    expf((f32)((ulonglong)(double)(float)(dVar3 + -162.88958740234375) >> 0x20));
    fVar2 = 9.18355e-41;
  }
  return fVar2;
}

