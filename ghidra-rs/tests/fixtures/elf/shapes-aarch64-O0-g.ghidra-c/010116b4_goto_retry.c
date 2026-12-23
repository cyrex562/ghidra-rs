
int goto_retry(int limit)

{
  int local_10;
  int local_c;
  int local_4;
  
                    /* Unresolved local var: int tries@[???]
                       Unresolved local var: int acc@[???] */
  local_c = 0;
  local_10 = 0;
  do {
    local_10 = local_10 + local_c * 3;
    local_c = local_c + 1;
    if (limit <= local_10) break;
  } while (local_c < 0x14);
  if (local_10 < 0x65) {
    local_4 = local_10;
  }
  else {
    local_4 = -local_10;
  }
  return local_4;
}

