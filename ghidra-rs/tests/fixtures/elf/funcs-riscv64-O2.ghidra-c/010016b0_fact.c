
long fact(ulong param_1)

{
  bool bVar1;
  long lVar2;
  
  gp = &__global_pointer_;
  if ((long)param_1 < 2) {
    lVar2 = 1;
  }
  else {
    lVar2 = 1;
    do {
      lVar2 = (long)((int)param_1 * (int)lVar2);
      bVar1 = 2 < param_1;
      param_1 = (long)((int)param_1 + -1);
    } while (bVar1);
  }
  return lVar2;
}

