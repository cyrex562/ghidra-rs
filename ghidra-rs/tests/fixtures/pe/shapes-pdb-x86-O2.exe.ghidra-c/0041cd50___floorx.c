
float10 * __cdecl __floorx(float10 *__return_storage_ptr__,float10 param_1)

{
  float10 fVar1;
  float10 fVar2;
  float10 *in_EAX;
  float10 *pfVar3;
  bool bVar4;
  float10 fVar5;
  undefined4 in_stack_00000008;
  
  fVar2 = (float10)CONCAT28(param_1._0_2_,CONCAT44(in_stack_00000008,__return_storage_ptr__));
  fVar1 = (float10)0;
  if ((fVar2 != fVar1) || (NAN(fVar2) || NAN(fVar1))) {
    in_EAX = (float10 *)(uint)param_1._0_2_;
    if (((uint)in_EAX & 0x7fff) < 0x403e) {
      bVar4 = ((int)(short)param_1._0_2_ & 0x80000000U) == 0;
      pfVar3 = (float10 *)CONCAT31((int3)(char)((unkuint10)param_1 >> 8),bVar4);
      fVar5 = (float10)-9.223372e+18 + fVar2 + (float10)9.223372e+18;
      if (bVar4) {
        fVar5 = fVar2 + (float10)9.223372e+18 + (float10)-9.223372e+18;
      }
      if ((0x3ffe < ((uint)in_EAX & 0x7fff)) && (fVar1 < fVar5 - fVar2)) {
        return pfVar3;
      }
      return pfVar3;
    }
  }
  return in_EAX;
}

