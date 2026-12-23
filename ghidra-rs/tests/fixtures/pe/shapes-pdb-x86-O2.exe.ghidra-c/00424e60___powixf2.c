
float10 * __cdecl __powixf2(float10 *__return_storage_ptr__,float10 param_1,int param_2)

{
  float10 *pfVar1;
  
  if (2 < (int)param_1._4_4_ + 1U) {
    pfVar1 = param_1._4_4_;
    do {
      pfVar1 = (float10 *)((int)pfVar1 / 2);
    } while (2 < (int)pfVar1 + 1U);
  }
  if ((int)param_1._4_4_ < 0) {
    return param_1._4_4_;
  }
  return param_1._4_4_;
}

