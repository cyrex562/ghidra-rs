
/* WARNING: Unknown calling convention */

f32 fdimf(f32 x,f32 y)

{
  f32 in__r3;
  undefined4 in_f1;
  undefined4 in_f2;
  
  if (!NAN((double)CONCAT44(x,in_f1))) {
    if (NAN((double)CONCAT44(y,in_f2)) || NAN((double)CONCAT44(y,in_f2))) {
      return in__r3;
    }
    if ((double)CONCAT44(x,in_f1) <= (double)CONCAT44(y,in_f2)) {
      return 9.18355e-41;
    }
  }
  return in__r3;
}

