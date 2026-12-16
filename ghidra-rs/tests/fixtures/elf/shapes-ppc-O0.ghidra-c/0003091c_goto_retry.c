
int goto_retry(int param_1)

{
  int local_14;
  int local_10;
  int local_8;
  
  local_10 = 0;
  local_14 = 0;
  do {
    local_14 = local_14 + local_10 * 3;
    local_10 = local_10 + 1;
    if (param_1 <= local_14) break;
  } while (local_10 < 0x14);
  if (local_14 < 0x65) {
    local_8 = local_14;
  }
  else {
    local_8 = -local_14;
  }
  return local_8;
}

