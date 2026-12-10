
int word_count(char *param_1)

{
  bool bVar1;
  int local_c;
  char *local_8;
  
  local_c = 0;
  bVar1 = false;
  for (local_8 = param_1; *local_8 != '\0'; local_8 = local_8 + 1) {
    if (*local_8 == ' ') {
      bVar1 = false;
    }
    else if (!bVar1) {
      bVar1 = true;
      local_c = local_c + 1;
    }
  }
  return local_c;
}

