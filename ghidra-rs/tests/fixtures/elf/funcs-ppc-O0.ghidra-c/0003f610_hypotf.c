
/* WARNING: Unknown calling convention */

f32 hypotf(f32 x,f32 y)

{
  bool bVar1;
  f32 fVar2;
  undefined4 in_f1;
  double dVar3;
  undefined4 in_f2;
  f64 fVar4;
  
  dVar3 = (double)CONCAT44(x,in_f1);
  fVar2 = 9.18355e-41;
                    /* Unresolved local var: f32 major@[???]
                       Unresolved local var: f32 minor@[???]
                       Unresolved local var: f32 lower@[???]
                       Unresolved local var: f32 upper@[???]
                       Unresolved local var: f32 scale@[???]
                       Unresolved local var: u32 remove_sign@[???] */
  if ((ABS((float)dVar3) != INFINITY) &&
     (bVar1 = ABS((float)(double)CONCAT44(y,in_f2)) == INFINITY, fVar2 = (f32)(uint)bVar1, !bVar1))
  {
    fVar2 = 9.18355e-41;
    if ((!NAN(dVar3)) && (!NAN((double)CONCAT44(y,in_f2)) && !NAN((double)CONCAT44(y,in_f2)))) {
      fVar4 = sqrt((f64)(dVar3 * dVar3 + (double)CONCAT44(y,in_f2) * (double)CONCAT44(y,in_f2)));
      fVar2 = (f32)((ulonglong)fVar4 >> 0x20);
    }
  }
  return fVar2;
}

