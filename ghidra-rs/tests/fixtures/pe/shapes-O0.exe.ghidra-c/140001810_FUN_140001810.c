
int FUN_140001810(int param_1)

{
  int local_18;
  int local_14;
  int local_c;
  
  local_14 = 0;
  local_18 = 0;
  do {
    local_18 = local_14 * 3 + local_18;
    local_14 = local_14 + 1;
    if (param_1 <= local_18) break;
  } while (local_14 < 0x14);
  if (local_18 < 0x65) {
    local_c = local_18;
  }
  else {
    local_c = -local_18;
  }
  return local_c;
}

