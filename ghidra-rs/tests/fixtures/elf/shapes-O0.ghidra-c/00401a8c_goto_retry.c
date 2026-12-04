
int goto_retry(int param_1)

{
  int local_10;
  int local_c;
  
  local_10 = 0;
  local_c = 0;
  do {
    local_c = local_c + local_10 * 3;
    local_10 = local_10 + 1;
    if (param_1 <= local_c) break;
  } while (local_10 < 0x14);
  if (100 < local_c) {
    local_c = -local_c;
  }
  return local_c;
}

