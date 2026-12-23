
/* WARNING: Unknown calling convention */

int goto_retry(int limit)

{
  int acc;
  int tries;
  int local_8;
  
  tries = 0;
  acc = 0;
  do {
    acc = tries * 3 + acc;
    tries = tries + 1;
    if (limit <= acc) break;
  } while (tries < 0x14);
  if (acc < 0x65) {
    local_8 = acc;
  }
  else {
    local_8 = -acc;
  }
  return local_8;
}

