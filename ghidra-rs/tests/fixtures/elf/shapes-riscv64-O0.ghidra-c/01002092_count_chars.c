
long count_chars(char *param_1,char param_2)

{
  int local_20;
  char *local_18;
  
  gp = &__global_pointer_;
  local_20 = 0;
  for (local_18 = param_1; *local_18 != '\0'; local_18 = local_18 + 1) {
    if (*local_18 == param_2) {
      local_20 = local_20 + 1;
    }
  }
  return (long)local_20;
}

