
void apply(code *param_1,int param_2)

{
  gp = &__global_pointer_;
  (*param_1)((long)param_2,param_1);
  return;
}

