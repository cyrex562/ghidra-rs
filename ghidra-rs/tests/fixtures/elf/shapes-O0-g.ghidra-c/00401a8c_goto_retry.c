
int goto_retry(int limit)

{
  int limit_local;
  int tries;
  int acc;
  
  tries = 0;
  acc = 0;
  do {
    acc = acc + tries * 3;
    tries = tries + 1;
    if (limit <= acc) break;
  } while (tries < 0x14);
  if (100 < acc) {
    acc = -acc;
  }
  return acc;
}

