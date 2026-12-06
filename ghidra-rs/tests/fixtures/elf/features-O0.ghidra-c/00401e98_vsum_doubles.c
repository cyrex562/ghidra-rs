
double vsum_doubles(int param_1,long param_2)

{
  double *pdVar1;
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < param_1; local_14 = local_14 + 1) {
    if (*(uint *)(param_2 + 4) < 0xb0) {
      pdVar1 = (double *)((ulong)*(uint *)(param_2 + 4) + *(long *)(param_2 + 0x10));
      *(int *)(param_2 + 4) = *(int *)(param_2 + 4) + 0x10;
    }
    else {
      pdVar1 = *(double **)(param_2 + 8);
      *(double **)(param_2 + 8) = pdVar1 + 1;
    }
    local_10 = *pdVar1 + local_10;
  }
  return local_10;
}

