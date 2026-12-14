
long dispatch(int param_1,int param_2,int param_3)

{
  int local_14;
  
  gp = &__global_pointer_;
  if ((param_1 < 0) || (2 < param_1)) {
    local_14 = 0;
  }
  else {
    local_14 = (*(code *)(&op_table)[param_1])((long)param_2,(long)param_3,(&op_table)[param_1]);
  }
  return (long)local_14;
}

