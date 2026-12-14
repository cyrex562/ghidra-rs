
long sum_all(long param_1)

{
  int *piVar1;
  long lVar2;
  undefined1 *puVar3;
  undefined1 auStack_30 [8];
  undefined1 auStack_28 [40];
  
  gp = &__global_pointer_;
  lVar2 = 0;
  if (0 < param_1) {
    puVar3 = auStack_30;
    do {
      piVar1 = (int *)(puVar3 + -8);
      puVar3 = puVar3 + 8;
      lVar2 = (long)((int)lVar2 + *piVar1);
    } while (puVar3 != auStack_28 + (param_1 - 1U & 0xffffffff) * 8);
  }
  return lVar2;
}

