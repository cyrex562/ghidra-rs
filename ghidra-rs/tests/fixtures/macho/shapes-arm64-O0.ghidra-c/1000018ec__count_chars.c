
int _count_chars(char *param_1,char param_2)

{
  int local_10;
  char *local_8;
  
  local_10 = 0;
  for (local_8 = param_1; *local_8 != '\0'; local_8 = local_8 + 1) {
    if (*local_8 == param_2) {
      local_10 = local_10 + 1;
    }
  }
  return local_10;
}

