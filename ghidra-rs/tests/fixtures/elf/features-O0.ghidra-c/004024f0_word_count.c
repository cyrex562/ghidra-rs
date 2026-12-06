
int word_count(char *param_1)

{
  bool bVar1;
  char *local_20;
  int local_10;
  
  local_10 = 0;
  bVar1 = false;
  for (local_20 = param_1; *local_20 != '\0'; local_20 = local_20 + 1) {
    if (*local_20 == ' ') {
      bVar1 = false;
    }
    else if (!bVar1) {
      bVar1 = true;
      local_10 = local_10 + 1;
    }
  }
  return local_10;
}

