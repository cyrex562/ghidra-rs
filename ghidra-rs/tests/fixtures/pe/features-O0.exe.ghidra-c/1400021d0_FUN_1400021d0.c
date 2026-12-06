
int FUN_1400021d0(char *param_1)

{
  bool bVar1;
  int local_14;
  char *local_10;
  
  local_14 = 0;
  bVar1 = false;
  for (local_10 = param_1; *local_10 != '\0'; local_10 = local_10 + 1) {
    if (*local_10 == ' ') {
      bVar1 = false;
    }
    else if (!bVar1) {
      bVar1 = true;
      local_14 = local_14 + 1;
    }
  }
  return local_14;
}

