
int count_chars(char *param_1,char param_2)

{
  int local_8;
  
  local_8 = 0;
  for (; *param_1 != '\0'; param_1 = param_1 + 1) {
    if (*param_1 == param_2) {
      local_8 = local_8 + 1;
    }
  }
  return local_8;
}

