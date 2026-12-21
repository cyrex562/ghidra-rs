
int _count_chars(char *param_1,char param_2)

{
  int local_18;
  char *local_10;
  
  local_18 = 0;
  for (local_10 = param_1; *local_10 != '\0'; local_10 = local_10 + 1) {
    if (*local_10 == param_2) {
      local_18 = local_18 + 1;
    }
  }
  return local_18;
}

