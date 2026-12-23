
____u8 sqlite3DbMallocZero(long param_1,usize param_2)

{
  ____u8 dest;
  
  if (param_1 == 0) {
    dest = (____u8)sqlite3Malloc(param_2);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(param_1,param_2);
  }
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,param_2);
  }
  return dest;
}

