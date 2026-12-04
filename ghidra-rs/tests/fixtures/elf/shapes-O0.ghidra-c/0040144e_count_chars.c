
int count_chars(char *param_1,char param_2)

{
  char *local_20;
  int local_c;
  
  local_c = 0;
  for (local_20 = param_1; *local_20 != '\0'; local_20 = local_20 + 1) {
    if (param_2 == *local_20) {
      local_c = local_c + 1;
    }
  }
  return local_c;
}

