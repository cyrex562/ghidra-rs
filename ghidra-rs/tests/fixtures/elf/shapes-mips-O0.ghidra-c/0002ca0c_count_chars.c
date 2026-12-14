
int count_chars(char *param_1,char param_2)

{
  int local_14;
  char *local_c;
  
  local_14 = 0;
  for (local_c = param_1; *local_c != '\0'; local_c = local_c + 1) {
    if (*local_c == param_2) {
      local_14 = local_14 + 1;
    }
  }
  return local_14;
}

