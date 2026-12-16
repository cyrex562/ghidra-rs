
c_longlong ffsll(c_longlong i)

{
  int in__r3;
  longlong lVar1;
  undefined4 in__r4;
  
  if (in__r3 == 0) {
    lVar1 = LZCOUNT(in__r4) + 0x20;
  }
  else {
    lVar1 = LZCOUNT(in__r3);
  }
  return 0x40U - lVar1 & 0x7f;
}

