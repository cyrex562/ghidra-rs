
/* WARNING: Removing unreachable block (ram,0x01002498) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long sum_all(int param_1)

{
  int iStack_6c;
  int iStack_68;
  int *piStack_60;
  int local_38 [14];
  
  gp = &__global_pointer_;
  iStack_68 = 0;
  piStack_60 = local_38;
  for (iStack_6c = 0; iStack_6c < param_1; iStack_6c = iStack_6c + 1) {
    iStack_68 = iStack_68 + *piStack_60;
    piStack_60 = piStack_60 + 2;
  }
  return (long)iStack_68;
}

