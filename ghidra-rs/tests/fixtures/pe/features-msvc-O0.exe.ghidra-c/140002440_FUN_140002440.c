
int FUN_140002440(char *param_1)

{
  bool bVar1;
  char *local_res8;
  int local_14;
  
  local_14 = 0;
  bVar1 = false;
  for (local_res8 = param_1; *local_res8 != '\0'; local_res8 = local_res8 + 1) {
    if (*local_res8 == ' ') {
      bVar1 = false;
    }
    else if (!bVar1) {
      bVar1 = true;
      local_14 = local_14 + 1;
    }
  }
  return local_14;
}

